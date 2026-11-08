"""引擎层异常。

引擎的失败处理原则与配置层相反：**配置错误必须当场炸**（写错了却静默生效，
现场永远查不出来），而**检查项错误必须被隔离**（一条规则崩了不能拖垮整轮，
否则一条写错的规则就能让整个巡检交白卷）。

所以这里只有两类：

- :class:`ParamError` —— 规则参数与 checker 对不上，属于**配置错误**，
  由调用方决定是中断配置校验还是记为单条失败
- :class:`EngineError` —— 引擎自身的前置条件不满足（没有远程依赖、状态库不可用等）
"""

from __future__ import annotations


class EngineError(Exception):
    """引擎无法继续（不是某条检查项失败）。"""


class ParamError(EngineError):
    """规则参数与 checker 的 params 对不上。

    三种情况全部归到这里：未知键（拼写错）、缺必填键、值类型不符。
    契约 §5.2 要求"缺参数就抛异常并指明缺哪个键"——只说"参数错误"
    等于让人去猜，所以这几种消息里都把可选键名列出来。
    """

    def __init__(self, message: str, *, rule_id: str = "", checker_id: str = "") -> None:
        self.rule_id = rule_id
        self.checker_id = checker_id
        super().__init__(message)


class CheckerTimeout(EngineError):
    """检查项超时。

    只做记录用——真正的"放弃"发生在 :mod:`engine.task` 里（``future.result(timeout)``）。
    被放弃的线程无法从外部杀死，这一点在报告里必须如实说明，不能假装它停了。
    """

    def __init__(self, checker_id: str, timeout: float) -> None:
        self.checker_id = checker_id
        self.timeout = timeout
        super().__init__(f"检查项 {checker_id} 超过 {timeout:g} 秒未完成，已放弃等待")


__all__ = ["CheckerTimeout", "EngineError", "ParamError"]
