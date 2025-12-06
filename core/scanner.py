"""
Base Scanner Class
Provides common functionality for all scanning modules.
"""
import threading
import time
from abc import ABC, abstractmethod
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Dict, List, Any, Optional


class BaseScanner(ABC):
    """Abstract base class for all scanners."""
    
    def __init__(self, target: str, threads: int = 10, timeout: int = 5):
        self.target = target
        self.threads = threads
        self.timeout = timeout
        self.results: List[Dict[str, Any]] = []
        self.is_running = False
        self.progress = 0
        self.total_tasks = 0
        self.completed_tasks = 0
        self._stop_event = threading.Event()
        self.on_progress: Optional[Callable[[int, str], None]] = None
        self.on_result: Optional[Callable[[Dict], None]] = None
        self.on_complete: Optional[Callable[[List[Dict]], None]] = None
        self.on_error: Optional[Callable[[str], None]] = None
        self.start_time = None
        self.end_time = None
    
    @property
    @abstractmethod
    def name(self) -> str:
        """Return scanner name."""
        pass
    
    @abstractmethod
    def scan(self) -> List[Dict[str, Any]]:
        """Perform the scan. Must be implemented by subclasses."""
        pass
    
    def start(self) -> None:
        """Start scanning in a background thread."""
        if self.is_running:
            return
        self._stop_event.clear()
        self.results = []
        self.progress = 0
        self.completed_tasks = 0
        self.is_running = True
        self.start_time = time.time()
        
        thread = threading.Thread(target=self._run_scan, daemon=True)
        thread.start()
    
    def stop(self) -> None:
        """Stop the scan."""
        self._stop_event.set()
        self.is_running = False
        self.end_time = time.time()
    
    def _run_scan(self) -> None:
        """Internal method to run the scan."""
        try:
            self.results = self.scan()
            self.end_time = time.time()
            self.is_running = False
            if self.on_complete:
                self.on_complete(self.results)
        except Exception as e:
            self.is_running = False
            if self.on_error:
                self.on_error(str(e))
    
    def update_progress(self, message: str = "") -> None:
        """Update progress and notify callback."""
        self.completed_tasks += 1
        if self.total_tasks > 0:
            self.progress = int((self.completed_tasks / self.total_tasks) * 100)
        if self.on_progress:
            self.on_progress(self.progress, message)
    
    def add_result(self, result: Dict[str, Any]) -> None:
        """Add a result and notify callback."""
        self.results.append(result)
        if self.on_result:
            self.on_result(result)
    
    def should_stop(self) -> bool:
        """Check if scan should stop."""
        return self._stop_event.is_set()
    
    def run_threaded(self, tasks: List[Any], worker_func: Callable) -> List[Any]:
        """Run tasks in parallel using thread pool."""
        results = []
        self.total_tasks = len(tasks)
        
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(worker_func, task): task for task in tasks}
            
            for future in as_completed(futures):
                if self.should_stop():
                    executor.shutdown(wait=False, cancel_futures=True)
                    break
                try:
                    result = future.result()
                    if result:
                        results.append(result)
                        self.add_result(result)
                except Exception as e:
                    pass
                self.update_progress()
        
        return results
    
    def get_duration(self) -> float:
        """Get scan duration in seconds."""
        if self.start_time and self.end_time:
            return self.end_time - self.start_time
        elif self.start_time:
            return time.time() - self.start_time
        return 0.0
    
    def get_stats(self) -> Dict[str, Any]:
        """Get scan statistics."""
        return {
            "scanner": self.name,
            "target": self.target,
            "total_results": len(self.results),
            "duration": round(self.get_duration(), 2),
            "threads": self.threads,
            "status": "running" if self.is_running else "completed"
        }
