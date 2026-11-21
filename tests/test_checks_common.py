"""``checks/_common.py``：所有 checker 共用的取数口径。

这个文件被 12 个 checker 引用，但它自己的分支一直没被单独测 —— 覆盖率上是 71%，
而没盖住的正是"配置写错了会怎样"那几条：

| 分支 | 不测的后果 |
|---|---|
| ``resolve_source`` 拿到 LogSource 实例 / dict | 两种来源形状只测一种，另一种静默返回 None → 该规则的日志类结论全空 |
| ``load_events`` 的 ``events_by_source`` | 增量模式下"没变的源不在索引里"是正常状态，走错分支会当成配置错误 |
| 有事件但一条都对不上 source | 这是**配置不一致**，必须报错；静默返回空等于把漏检说成安全 |
| ``parse_level(None)`` | 没配 level 时应当原样用默认值 |
"""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from intranet_inspection.checks._common import (
    load_events,
    parse_level,
    resolve_source,
)
from intranet_inspection.models import Event, Severity
from intranet_inspection.reader import FileReader, LogSource


def _ctx(**extras):
    return SimpleNamespace(extras=extras, reader=FileReader())


def _event(source: str, raw: str) -> Event:
    return Event(
        ts=datetime(2026, 11, 8, 13, 0, 0, tzinfo=timezone.utc),
        source=source,
        raw=raw,
        locator=f"/var/log/{source}:1",
    )


# ---------------------------------------------------------------- resolve_source


def test_resolve_source_accepts_logsource_instances():
    """引擎传进来的是 ``LogSource`` 实例（不是 dict）。"""
    src = LogSource(name="auth", candidates=("/var/log/auth.log",))
    assert resolve_source(_ctx(log_sources=[src]), "auth") is src


def test_resolve_source_accepts_raw_dicts():
    """配置层原样透传时是 dict；这条分支不测，站点配的源就永远解析不出来。"""
    got = resolve_source(
        _ctx(log_sources=[{"name": "auth", "format": "syslog", "candidates": ["/var/log/a.log"]}]),
        "auth",
    )
    assert isinstance(got, LogSource)
    assert got.name == "auth"


def test_resolve_source_returns_none_when_absent():
    assert resolve_source(_ctx(log_sources=[]), "auth") is None


# ---------------------------------------------------------------- load_events


def test_load_events_from_events_by_source_without_name_flattens():
    ctx = _ctx(events_by_source={"auth": [_event("auth", "line-a")], "web": [_event("web", "line-w")]})
    assert len(load_events(ctx)) == 2


def test_load_events_from_events_by_source_by_name():
    ctx = _ctx(events_by_source={"auth": [_event("auth", "line-a")], "web": [_event("web", "line-w")]})
    got = load_events(ctx, "auth")
    assert [e.raw for e in got] == ["line-a"]


def test_load_events_missing_source_in_incremental_index_is_empty_not_error():
    """增量模式下没变的源不在索引里 —— 这是正常状态，不是配置错误。"""
    ctx = _ctx(events_by_source={"web": [_event("web", "line-w")]})
    assert load_events(ctx, "auth") == []


def test_load_events_from_preset_without_name_returns_all():
    ctx = _ctx(events=[_event("auth", "line-a"), _event("web", "line-w")])
    assert len(load_events(ctx)) == 2


def test_load_events_preset_source_mismatch_raises():
    """有事件但一条都对不上 source = 配置写错了，必须当场报错。"""
    ctx = _ctx(events=[_event("auth_log", "line-a")])
    with pytest.raises(KeyError) as exc:
        load_events(ctx, "auth")
    assert "auth_log" in str(exc.value)


def test_load_events_falls_back_to_reader(tmp_path):
    """既没预置事件也没索引时，按 log_sources 现读一遍 —— checker 单独跑就走这条。"""
    log = tmp_path / "auth.log"
    log.write_text(
        "2026-11-08T13:00:00.000000+08:00 h sshd[1]: Failed password for root "
        "from 192.168.96.1 port 5000 ssh2\n",
        encoding="utf-8",
    )
    ctx = _ctx(
        log_sources=[LogSource(name="auth", candidates=(log.as_posix(),), fmt="syslog")]
    )
    got = load_events(ctx, "auth")
    assert len(got) == 1
    assert got[0].source == "auth"


def test_load_events_without_source_and_without_extras_is_empty():
    assert load_events(_ctx()) == []


# ---------------------------------------------------------------- parse_level


def test_parse_level_none_returns_default():
    assert parse_level(None, default=Severity.MEDIUM) is Severity.MEDIUM
    assert parse_level("", default=Severity.LOW) is Severity.LOW


def test_parse_level_unknown_value_falls_back():
    assert parse_level("critical", default=Severity.HIGH) is Severity.HIGH
