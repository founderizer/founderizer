"""The place helper (place.py): the lock of an env file's folder."""
import fcntl
import os
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import place


class EnvFolderLock(unittest.TestCase):
    def test_a_held_folder_lock_ends_a_write_with_words_and_a_freed_one_is_taken(self):
        """flock takes an exclusive lock on a descriptor that is only open to read, and an env file's folder is most
        often 0755, so any user of the host can hold its lock. Bugs: a wait with no end, so that user holds every write
        of the place helper for ever; no wait at all, so a write that meets another write fails."""
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "app.env")
            with open(path, "w") as f:
                f.write("A=1\n")
            where = {"where": path}
            held = os.open(folder, os.O_RDONLY)
            freed = threading.Timer(0.5, os.close, [held])
            try:
                fcntl.flock(held, fcntl.LOCK_EX)
                with patch.object(place, "ENV_LOCK_WAIT", 0.3):
                    start = time.monotonic()
                    with self.assertRaisesRegex(place.Refused, "held the folder of .*: nothing was written"):
                        place.env_place({}, "app", where, None, None, "0" * 32)
                    self.assertLess(time.monotonic() - start, 5)
                freed.start()
                with patch.object(place, "ENV_LOCK_WAIT", 10):
                    start = time.monotonic()
                    self.assertEqual(place.env_place({}, "app", where, None, None, "0" * 32), {"writable": True})
                    self.assertGreater(time.monotonic() - start, 0.2)
            finally:
                if freed.is_alive() or freed.finished.is_set():
                    freed.join()                # the timer closes the holder's descriptor
                else:
                    os.close(held)


if __name__ == "__main__":
    unittest.main()
