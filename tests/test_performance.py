"""Regression tests for Win32/POSIX caching, SQLite indexes, and query pushdown optimizations."""

from __future__ import annotations

import os
import pathlib
from types import SimpleNamespace
from typing import Any

import numpy as np
import pandas as pd
import pytest
from assertpy import assert_that
from sqlalchemy import text

from lanspector import platform as platform_mod
from lanspector.constants import PERM_TABLE_SUFFIX, PII_TABLE_SUFFIX
from lanspector.crawler import crawl
from lanspector.platform import bitmask_to_code, get_owner_and_permissions
from lanspector.reader import CrawlReader, _decode_bitmask_frame
from tests.conftest import SampleTree


def test_win32_single_rpc_and_sid_cache(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    """Verify Win32 path uses a single GetFileSecurity call and caches SID resolutions."""
    sample = tmp_path / "doc.txt"
    sample.write_text("hello", encoding="utf-8")

    class _FakeSid:
        def __init__(self, sid_str: str) -> None:
            self._s = sid_str

        def __bytes__(self) -> bytes:
            return self._s.encode("utf-8")

        def __str__(self) -> str:
            return f"PySID:{self._s}"

    class _FakeWinError(Exception):
        def __init__(self, winerror: int) -> None:
            super().__init__(f"winerror={winerror}")
            self.winerror = winerror

    owner_sid = _FakeSid("S-1-5-21-1001")
    group_sid = _FakeSid("S-1-5-21-2002")
    dead_sid = _FakeSid("S-1-5-21-9999")
    transient_sid = _FakeSid("S-1-5-21-8888")

    class _FakeDacl:
        def __init__(self, aces: list[tuple[Any, int, _FakeSid]]) -> None:
            self._aces = aces

        def GetAceCount(self) -> int:
            return len(self._aces)

        def GetAce(self, idx: int) -> tuple[Any, int, _FakeSid]:
            return self._aces[idx]

    class _FakeSD:
        def __init__(self, o_sid: _FakeSid, aces: list[tuple[Any, int, _FakeSid]]) -> None:
            self._owner = o_sid
            self._dacl = _FakeDacl(aces)

        def GetSecurityDescriptorOwner(self) -> _FakeSid:
            return self._owner

        def GetSecurityDescriptorDacl(self) -> _FakeDacl:
            return self._dacl

    rpc_calls: list[int] = []
    lookup_calls: list[tuple[str | None, str]] = []

    def fake_get_file_security(_target: str, flags: int) -> _FakeSD:
        rpc_calls.append(flags)
        return _FakeSD(
            owner_sid,
            [
                ((0, 0), 2032127, group_sid),
                ((0, 0), 1179817, dead_sid),
            ],
        )

    def fake_lookup_sid(domain: str | None, sid: _FakeSid) -> tuple[str, str, int]:
        lookup_calls.append((domain, str(sid)))
        if sid is owner_sid:
            return ("jdoe", "CORP", 1)
        if sid is group_sid:
            return ("Finance", "CORP", 2)
        if sid is dead_sid:
            raise _FakeWinError(1332)
        raise _FakeWinError(5)

    fake_win32 = SimpleNamespace(
        OWNER_SECURITY_INFORMATION=0x01,
        DACL_SECURITY_INFORMATION=0x04,
        GetFileSecurity=fake_get_file_security,
        LookupAccountSid=fake_lookup_sid,
    )

    monkeypatch.setattr(platform_mod, "HAS_WIN32", True)
    monkeypatch.setattr(platform_mod, "_win32security", fake_win32)
    monkeypatch.setattr(platform_mod, "_SID_CACHE", {})

    # Inspect the same file twice — expect 2 combined GetFileSecurity RPCs, but only 1 LookupAccountSid per SID
    owner1, perms1 = get_owner_and_permissions(str(sample), permissions=True)
    owner2, perms2 = get_owner_and_permissions(str(sample), permissions=True)

    assert_that(rpc_calls).is_equal_to([0x05, 0x05])
    assert_that(owner1).is_equal_to("jdoe")
    assert_that(owner2).is_equal_to("jdoe")
    assert perms1 is not None and perms2 is not None
    assert_that([(p.domain, p.name, p.permission, p.object_type) for p in perms1]).is_equal_to(
        [
            ("CORP", "Finance", "Full Control(All)", "Group"),
            ("", "S-1-5-21-9999", "Read(RX)", "dead"),
        ]
    )
    assert_that(len(lookup_calls)).is_equal_to(3)

    # Dead SID resolves with Dead: prefix for owner queries from cache without an extra RPC
    dead_owner, _, dead_type = platform_mod._lookup_sid_cached(
        None, dead_sid, dead_owner_format=True
    )
    assert_that(dead_owner).is_equal_to("Dead:S-1-5-21-9999")
    assert_that(dead_type).is_equal_to("dead")
    assert_that(len(lookup_calls)).is_equal_to(3)

    # Transient non-1332 error is NOT cached
    name_err, _, type_err = platform_mod._lookup_sid_cached(None, transient_sid)
    assert_that(name_err).is_equal_to("AccessDenied")
    assert_that(type_err).is_equal_to("error")
    platform_mod._lookup_sid_cached(None, transient_sid)
    assert_that(len(lookup_calls)).is_equal_to(5)


def test_posix_owner_and_permissions_reuses_stat(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    """Verify POSIX path reuses a pre-fetched os.stat_result without extra lstat calls."""
    sample = tmp_path / "stat_reuse.txt"
    sample.write_text("abc", encoding="utf-8")
    sample.chmod(0o644)
    st = os.lstat(sample)

    def fail_lstat(_path: Any) -> Any:
        raise AssertionError("os.lstat should not be called when st is provided")

    monkeypatch.setattr(platform_mod, "HAS_WIN32", False)
    monkeypatch.setattr(platform_mod.os, "lstat", fail_lstat)

    owner, perms = get_owner_and_permissions(str(sample), permissions=True, st=st)
    assert_that(owner).is_not_empty()
    assert perms is not None
    assert_that([p.name for p in perms]).contains("Everyone")


def test_crawl_creates_sqlite_indexes(sample_tree: SampleTree, tmp_path: pathlib.Path) -> None:
    """Verify SQLite crawls create post-crawl indexes on main, permission, and PII tables."""
    db_path = tmp_path / "indexed.db"
    res = crawl(
        sample_tree.root,
        fout=db_path,
        scantype="fd",
        permissions=True,
        detect_pii_content=True,
        crawl_acls=False,
    )
    tbl = res.tablename

    with CrawlReader(db_path) as reader, reader.engine.connect() as conn:
        main_idxs = {row[1] for row in conn.execute(text(f"PRAGMA index_list([{tbl}])")).fetchall()}
        perm_idxs = {
            row[1]
            for row in conn.execute(
                text(f"PRAGMA index_list([{tbl}{PERM_TABLE_SUFFIX}])")
            ).fetchall()
        }
        pii_idxs = {
            row[1]
            for row in conn.execute(
                text(f"PRAGMA index_list([{tbl}{PII_TABLE_SUFFIX}])")
            ).fetchall()
        }

    assert_that(main_idxs).contains(
        f"idx_{tbl}_path_fname",
        f"idx_{tbl}_bytes",
        f"idx_{tbl}_md5",
        f"idx_{tbl}_owner",
    )
    assert_that(perm_idxs).contains(f"idx_{tbl}{PERM_TABLE_SUFFIX}_id")
    assert_that(pii_idxs).contains(f"idx_{tbl}{PII_TABLE_SUFFIX}_id")


def test_decode_bitmask_frame_matches_scalar() -> None:
    """Verify lookup-table bitmask frame decoding matches bitmask_to_code across values."""
    values: list[Any] = [*range(70), None, np.nan]
    cols = pd.MultiIndex.from_tuples([("CORP", "Finance"), ("BUILTIN", "Everyone")])
    df = pd.DataFrame([values, list(reversed(values))], index=cols).T
    decoded = _decode_bitmask_frame(df)
    expected = df.map(bitmask_to_code)
    pd.testing.assert_frame_equal(decoded, expected)


def test_sql_pushdown_queries_handle_filters(sample_tree: SampleTree) -> None:
    """Verify SQL-pushed reader queries support owner and subdir filters accurately."""
    with CrawlReader(sample_tree.files_db) as db:
        full_df = db.crawl()
        owner = str(full_df["owner"].dropna().iloc[0])
        finance_subdir = str(sample_tree.root / "finance")

        top_files = db.largest_files(limit=5, owner=owner, subdir=finance_subdir)
        assert_that(len(top_files)).is_greater_than(0)
        assert_that(all(str(p).startswith(finance_subdir) for p in top_files["path"])).is_true()

        top_dirs = db.largest_subdirectories(limit=5, owner=owner, subdir=finance_subdir)
        assert_that(len(top_dirs)).is_greater_than(0)

        top_users = db.largest_users(owner=owner, subdir=finance_subdir)
        assert_that(top_users["owner"].tolist()).is_equal_to([owner])

        oldest = db.oldest_entries(limit=5, owner=owner, subdir=finance_subdir)
        assert_that(len(oldest)).is_greater_than(0)

        longest = db.find_longest_path(limit=5)
        assert_that(len(longest)).is_greater_than(0)
        assert_that(longest["length"].is_monotonic_decreasing).is_true()

        dup_md5 = db.find_duplicate_md5(owner=owner)
        assert_that(len(dup_md5)).is_greater_than_or_equal_to(2)

        dead = db.find_objects_owned_by_dead_sids(subdir=finance_subdir)
        assert_that(dead.empty).is_true()


def test_dead_sid_query_is_case_sensitive(sample_tree: SampleTree, tmp_path: pathlib.Path) -> None:
    """Verify find_objects_owned_by_dead_sids matches Dead*/S-1-5* case-sensitively."""
    db_path = tmp_path / "dead_sid.db"
    res = crawl(sample_tree.root / "finance", fout=db_path, scantype="fd", crawl_acls=False)
    tbl = res.tablename

    with CrawlReader(db_path) as db:
        with db.engine.begin() as conn:
            conn.execute(text(f"UPDATE [{tbl}] SET owner = 'deadpool' WHERE Id = 0"))
            conn.execute(text(f"UPDATE [{tbl}] SET owner = 'Dead:S-1-5-21-1' WHERE Id = 1"))
            conn.execute(text(f"UPDATE [{tbl}] SET owner = 'S-1-5-21-2' WHERE Id = 2"))

        dead = db.find_objects_owned_by_dead_sids()
        assert_that(sorted(dead["owner"].tolist())).is_equal_to(["Dead:S-1-5-21-1", "S-1-5-21-2"])
