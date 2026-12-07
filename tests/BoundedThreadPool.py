import os
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any, Callable

# 在 Windows 终端中启用 ANSI 颜色转义支持
if os.name == "nt":
    os.system("")


class ColorLogger:
    """线程安全的终端彩色日志打印工具。"""

    CYAN = "\033[96m"
    YELLOW = "\033[93m"
    GREEN = "\033[92m"
    MAGENTA = "\033[95m"
    RED = "\033[91m"
    RESET = "\033[0m"

    _lock = threading.Lock()

    @classmethod
    def log(cls, color: str, icon: str, tag: str, message: str) -> None:
        """加锁输出带颜色和状态标签的日志，防止多线程打印串行。

        Args:
            color: ANSI 颜色转义码。
            icon: 状态图标（如 ✅、⏳）。
            tag: 状态文本标签（如 RUNNING、DONE）。
            message: 具体日志内容。
        """
        with cls._lock:
            print(f"{color}{icon} [{tag}] {message}{cls.RESET}", flush=True)


class BoundedThreadPool:
    """带自动阻塞（背压）机制的有界线程池。

    当正在执行的任务数与排队等待的任务数之和达到上限时，外部调用 submit()
    会自动挂起阻塞，防止无限循环投递任务导致内存溢出（OOM）。
    """

    def __init__(self, max_workers: int = 10, max_queue_size: int = 100) -> None:
        """初始化有界线程池。

        Args:
            max_workers: 最大并发工作线程数，必须大于 0。
            max_queue_size: 允许在队列中排队等待的最大任务数，不能为负数。

        Raises:
            ValueError: 当 max_workers 小于等于 0 或 max_queue_size 小于 0 时抛出。
        """
        if max_workers <= 0 or max_queue_size < 0:
            raise ValueError("max_workers 必须大于 0，max_queue_size 不能为负数")

        self._executor = ThreadPoolExecutor(max_workers=max_workers)
        self._semaphore = threading.BoundedSemaphore(max_workers + max_queue_size)

    def submit(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Future:
        """向线程池提交一个可调用任务。

        若当前在途任务总数（运行中 + 排队中）已达上限，调用线程将在此处阻塞，
        直到有已提交的任务执行完毕并释放名额。

        Args:
            fn: 需要异步执行的目标函数。
            *args: 传递给目标函数的位置参数。
            **kwargs: 传递给目标函数的关键字参数。

        Returns:
            代表该任务异步执行状态的 Future 对象。

        Raises:
            RuntimeError: 当线程池已经关闭（shutdown）后仍尝试提交任务时抛出。
        """
        self._semaphore.acquire()
        try:
            future = self._executor.submit(fn, *args, **kwargs)
        except Exception:
            self._semaphore.release()
            raise

        future.add_done_callback(self._release_semaphore)
        return future

    def _release_semaphore(self, _future: Future) -> None:
        """任务结束后的回调函数，用于释放信号量名额。

        Args:
            _future: 已完成或已取消的 Future 实例。
        """
        self._semaphore.release()

    def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
        """关闭线程池并释放底层线程资源。

        Args:
            wait: 是否阻塞等待所有已提交的任务执行完毕后再返回。
            cancel_futures: 是否取消所有尚未开始执行的排队任务。
        """
        self._executor.shutdown(wait=wait, cancel_futures=cancel_futures)

    def __enter__(self) -> "BoundedThreadPool":
        """进入上下文管理器。

        Returns:
            当前 BoundedThreadPool 实例。
        """
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
        """退出上下文管理器时自动等待所有已提交任务完成并关闭线程池。

        Args:
            exc_type: 异常类型（若未发生异常则为 None）。
            exc_val: 异常实例（若未发生异常则为 None）。
            exc_tb: 异常追踪栈信息（若未发生异常则为 None）。

        Returns:
            固定返回 False，不吞掉上下文内部抛出的异常。
        """
        self.shutdown(wait=True)
        return False


# ==================== while True 无限循环彩色压测示例 ====================
if __name__ == "__main__":

    def mock_io_task(task_id: int) -> None:
        """模拟耗时 IO 任务并输出不同阶段的彩色状态。

        Args:
            task_id: 任务编号。
        """
        thread_name = threading.current_thread().name
        ColorLogger.log(
            ColorLogger.YELLOW,
            "⏳",
            "RUNNING",
            f"[{thread_name}] 正在执行任务 #{task_id}...",
        )
        time.sleep(0.8)
        ColorLogger.log(
            ColorLogger.GREEN,
            "✅",
            "DONE   ",
            f"[{thread_name}] 完成任务 #{task_id}",
        )

    # 设定最多 3 个线程并发，队列最多缓存 5 个任务（总容量上限为 8）
    pool = BoundedThreadPool(max_workers=3, max_queue_size=5)
    task_counter = 0

    try:
        while True:
            task_counter += 1
            pool.submit(mock_io_task, task_counter)
            ColorLogger.log(
                ColorLogger.CYAN,
                "📥",
                "QUEUED ",
                f"已成功投递任务 #{task_counter}（活跃线程数: {threading.active_count()}）",
            )
    except KeyboardInterrupt:
        print()
        ColorLogger.log(
            ColorLogger.MAGENTA,
            "⚠️",
            "STOP   ",
            "检测到 Ctrl+C，停止接收新任务，正在等待剩余队列清空...",
        )
        pool.shutdown(wait=True)
        ColorLogger.log(
            ColorLogger.GREEN,
            "🏁",
            "EXIT   ",
            "所有在途任务已安全结束，线程池已关闭。",
        )