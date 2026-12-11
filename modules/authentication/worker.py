"""Threaded login worker, following the same queue pattern as the other modules."""

import threading

from .authentication import AuthenticationError, PasswordAuthenticator


class AuthenticationWorker(threading.Thread):
    """
    Reads (username, password) tuples from request_queue and puts the result in
    result_queue: a session token on success, or the exception on failure.
    A None item stops the worker.

    Several workers can share one PasswordAuthenticator; the slow PBKDF2 step
    runs outside its lock, so logins are checked in parallel.
    """

    def __init__(self, request_queue, result_queue, authenticator: PasswordAuthenticator):
        super().__init__(daemon=True)
        self.request_queue = request_queue
        self.result_queue = result_queue
        self.authenticator = authenticator

    def run(self):
        while True:
            item = self.request_queue.get()
            try:
                if item is None:
                    break
                if not isinstance(item, tuple) or len(item) != 2:
                    raise ValueError("Expected (username, password) tuple")
                username, password = item
                self.result_queue.put(self.authenticator.login(username, password))
            except (AuthenticationError, TypeError, ValueError) as error:
                self.result_queue.put(error)
            finally:
                self.request_queue.task_done()
