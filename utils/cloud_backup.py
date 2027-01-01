from typing import Protocol


class CloudBackupProvider(Protocol):
    name: str

    def connect(self) -> bool:
        ...

    def disconnect(self) -> None:
        ...

    def upload(self, encrypted_package_path: str) -> str:
        ...

    def download(self, remote_id: str, destination: str) -> bool:
        ...

    def list_backups(self) -> list[dict]:
        ...

    def delete(self, remote_id: str) -> bool:
        ...


AVAILABLE_CLOUD_PROVIDERS = ()
