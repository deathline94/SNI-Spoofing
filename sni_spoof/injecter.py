from abc import ABC, abstractmethod
import logging

from pydivert import WinDivert, Packet


class TcpInjector(ABC):
    def __init__(self, w_filter: str):
        self.w: WinDivert = WinDivert(w_filter)
        self._closed = False

    @abstractmethod
    def inject(self, packet: Packet):
        raise NotImplementedError

    def close(self):
        self._closed = True
        try:
            self.w.close()
        except OSError:
            pass

    def run(self):
        try:
            with self.w:
                while not self._closed:
                    try:
                        packet = self.w.recv(65575)
                    except OSError:
                        if self._closed:
                            break
                        raise
                    self.inject(packet)
        except OSError as exc:
            if not self._closed:
                logging.error("WinDivert injector stopped unexpectedly: %s", exc)
