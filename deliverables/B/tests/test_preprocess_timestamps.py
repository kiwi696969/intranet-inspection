"""时间戳归一化测试（FR-2.4）。"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from intranet_inspection.preprocess.timestamps import (
    epoch_to_utc,
    infer_year,
    parse_clf,
    parse_epoch_text,
    parse_iso8601,
    parse_rfc3164,
    parse_timestamp,
    parse_w3c,
    to_utc,
)

UTC = timezone.utc
NOW = datetime(2026, 11, 8, 14, 0, 0, tzinfo=UTC)


def test_iso8601_with_offset_to_utc():
    dt = parse_iso8601("2026-11-08T13:21:02.401221+08:00")
    assert dt == datetime(2026, 11, 8, 5, 21, 2, 401221, tzinfo=UTC)


def test_rfc3339_z_suffix():
    assert parse_iso8601("2026-11-08T05:09:48Z") == datetime(2026, 11, 8, 5, 9, 48, tzinfo=UTC)


def test_rfc3339_nanoseconds_truncated_to_micro():
    """3.10 的 fromisoformat 吃不下 9 位小数，必须截到 6 位。"""
    dt = parse_iso8601("2026-11-08T05:09:48.123456789Z")
    assert dt == datetime(2026, 11, 8, 5, 9, 48, 123456, tzinfo=UTC)


def test_clf_with_timezone():
    dt = parse_clf("08/Nov/2026:13:19:12 +0800")
    assert dt == datetime(2026, 11, 8, 5, 19, 12, tzinfo=UTC)


def test_clf_negative_timezone():
    dt = parse_clf("08/Nov/2026:00:19:12 -0500")
    assert dt == datetime(2026, 11, 8, 5, 19, 12, tzinfo=UTC)


def test_rfc3164_year_inferred_from_now():
    dt = parse_rfc3164("Nov  8 13:21:02", now=NOW)
    assert dt.year == 2026 and dt.month == 11 and dt.day == 8
    assert dt.tzinfo is not None


def test_rfc3164_year_rolls_back_across_new_year():
    """12 月的日志在 1 月被读到：应回退到去年，而不是"未来 11 个月"。"""
    now = datetime(2027, 1, 3, 0, 0, 0, tzinfo=UTC)
    dt = parse_rfc3164("Dec 31 23:59:59", now=now)
    assert dt.year == 2026


def test_rfc3164_same_day_stays_current_year():
    now = datetime(2027, 1, 3, 0, 0, 0, tzinfo=UTC)
    dt = parse_rfc3164("Jan  2 10:00:00", now=now)
    assert dt.year == 2027


def test_rfc3164_leap_day_fallback():
    """2 月 29 日在平年不该抛异常，退到 3 月 1 日也要给出时间。"""
    dt = infer_year(2, 29, 1, 2, 3, now=datetime(2027, 3, 1, tzinfo=UTC))
    assert dt.month in (2, 3) and dt.tzinfo is not None


def test_w3c_is_utc_not_local():
    """IIS 的 date/time 本身就是 UTC，再套本地时区就会整体偏 8 小时。"""
    dt = parse_w3c("2026-11-08 05:09:48")
    assert dt == datetime(2026, 11, 8, 5, 9, 48, tzinfo=UTC)


def test_epoch_text_auditd():
    dt = parse_epoch_text("audit(1794113388.412:1201)")
    assert dt == epoch_to_utc(1794113388, 412)
    assert dt.microsecond == 412000


def test_parse_timestamp_dispatch():
    assert parse_timestamp("2026-11-08T05:09:48Z") is not None
    assert parse_timestamp("08/Nov/2026:13:19:12 +0800") is not None
    assert parse_timestamp("Nov  8 13:21:02", now=NOW) is not None
    assert parse_timestamp("完全是别的东西", now=NOW) is None


def test_naive_becomes_utc():
    naive = datetime(2026, 11, 8, 5, 0, 0)
    assert to_utc(naive).tzinfo is UTC


@pytest.mark.parametrize("text", ["", "Nov", "2026-13-45T99:99:99Z"])
def test_bad_input_returns_none(text):
    assert parse_timestamp(text, now=NOW) is None
