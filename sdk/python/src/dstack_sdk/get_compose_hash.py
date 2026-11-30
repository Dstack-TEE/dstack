# SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
#
# SPDX-License-Identifier: Apache-2.0

"""Compose hash calculation module for dstack SDK.

Provides deterministic JSON serialization and SHA256 hashing of AppCompose configurations,
compatible with the TypeScript implementation.

This is not a Rust round-trip: input presence and form are preserved, without
adding Rust defaults (including empty lists and the input form of init_script).
The result is the deployed hash only when these exact serialized bytes are deployed.
Numeric edge cases can differ across SDKs: Go and JavaScript lose integer
precision above 2^53, while Python serializes 2.0 as 2.0 rather than 2.
"""

import hashlib
import json
from typing import Any
from typing import Dict
from typing import List
from typing import Literal
from typing import Optional
from typing import Union

KeyProviderKind = Literal["none", "kms", "local", "tpm", "sev-snp", "tdx-seal"]


class DockerConfig:
    """Docker configuration for app compose."""

    def __init__(
        self,
        registry: Optional[str] = None,
        username: Optional[str] = None,
        token_key: Optional[str] = None,
        **kwargs: Any,
    ) -> None:
        """Initialize a new ``DockerConfig`` instance."""
        self.registry = registry
        self.username = username
        self.token_key = token_key
        self._extra = dict(kwargs)
        self._explicit_nulls: set[str] = set()

    def to_dict(self) -> Dict[str, Any]:
        """Return a dictionary representation excluding ``None`` fields."""
        result: Dict[str, Any] = {}
        if self.registry is not None:
            result["registry"] = self.registry
        if self.username is not None:
            result["username"] = self.username
        if self.token_key is not None:
            result["token_key"] = self.token_key
        result.update(self._extra)
        for field in getattr(self, "_explicit_nulls", ()):
            if getattr(self, field, None) is None:
                result[field] = None
        return result


class Requirements:
    """Guest-side requirements for app compose."""

    def __init__(
        self,
        platforms: Optional[List[str]] = None,
        tdx_measure_acpi_tables: Optional[bool] = None,
        launch_token_hash: Optional[str] = None,
        health_check: bool = False,
        health_status_file: Optional[str] = None,
        gpu_policy: Optional[Dict[str, Any]] = None,
        ephemeral_data_disk: bool = False,
        unsafe_allow_disk_migration: bool = False,
        **kwargs: Any,
    ) -> None:
        """Initialize a new ``Requirements`` instance."""
        self.platforms = platforms
        self.tdx_measure_acpi_tables = tdx_measure_acpi_tables
        self.launch_token_hash = launch_token_hash
        self.health_check = health_check
        self.health_status_file = health_status_file
        self.gpu_policy = gpu_policy
        self.ephemeral_data_disk = ephemeral_data_disk
        self.unsafe_allow_disk_migration = unsafe_allow_disk_migration
        self._extra = dict(kwargs)
        self._explicit_nulls: set[str] = set()

    def to_dict(self) -> Dict[str, Any]:
        """Return a dictionary representation excluding ``None`` fields."""
        result: Dict[str, Any] = {}
        if self.platforms is not None:
            result["platforms"] = self.platforms
        if self.tdx_measure_acpi_tables is not None:
            result["tdx_measure_acpi_tables"] = self.tdx_measure_acpi_tables
        if self.launch_token_hash is not None:
            result["launch_token_hash"] = self.launch_token_hash
        # An explicit ``False`` and an absent field are the same request, and
        # the guest's Rust types skip serializing it in both cases; emitting it
        # here would give this SDK a digest no other one produces.
        if self.health_check:
            result["health_check"] = True
        # ``""`` and absent stay distinguishable: they are different app
        # composes, so they must be different hashes in every SDK.
        if self.health_status_file is not None:
            result["health_status_file"] = self.health_status_file
        if self.ephemeral_data_disk:
            result["ephemeral_data_disk"] = True
        if self.unsafe_allow_disk_migration:
            result["unsafe_allow_disk_migration"] = True
        if self.gpu_policy is not None:
            result["gpu_policy"] = {
                key: value
                for key, value in self.gpu_policy.items()
                if key != "rego" or value is not None
            }
        result.update(self._extra)
        for field in self._explicit_nulls:
            if getattr(self, field, None) is None:
                result[field] = None
        return result


class AppCompose:
    """App compose configuration."""

    def __init__(
        self,
        /,
        runner: str,
        manifest_version: Optional[Union[int, str]] = None,
        name: Optional[str] = None,
        features: Optional[List[str]] = None,  # Deprecated
        docker_compose_file: Optional[str] = None,
        docker_config: Optional[Union[DockerConfig, Dict[str, Any]]] = None,
        public_logs: Optional[bool] = None,
        public_sysinfo: Optional[bool] = None,
        public_tcbinfo: Optional[bool] = None,
        kms_enabled: Optional[bool] = None,
        gateway_enabled: Optional[bool] = None,
        tproxy_enabled: Optional[bool] = None,  # For backward compatibility
        local_key_provider_enabled: Optional[bool] = None,
        key_provider: Optional[KeyProviderKind] = None,
        key_provider_id: Optional[str] = None,
        allowed_envs: Optional[List[str]] = None,
        no_instance_id: Optional[bool] = None,
        secure_time: Optional[bool] = None,
        storage_discard: Optional[bool] = None,
        requirements: Optional[Union[Requirements, Dict[str, Any]]] = None,
        bash_script: Optional[str] = None,  # Legacy
        pre_launch_script: Optional[str] = None,  # Legacy
        snapshotter: Optional[str] = None,
        **kwargs: Any,
    ) -> None:
        """Initialize a new ``AppCompose`` instance with arbitrary extra fields."""
        self.runner = runner
        self.snapshotter = snapshotter
        self.manifest_version = manifest_version
        self.name = name
        self.features = features
        self.docker_compose_file = docker_compose_file
        self.docker_config: Optional[DockerConfig]
        if isinstance(docker_config, dict):
            self.docker_config = DockerConfig(**docker_config)
            self.docker_config._explicit_nulls = {
                key
                for key in ("registry", "username", "token_key")
                if key in docker_config and docker_config[key] is None
            }
        else:
            self.docker_config = docker_config
        self.public_logs = public_logs
        self.public_sysinfo = public_sysinfo
        self.public_tcbinfo = public_tcbinfo
        self.kms_enabled = kms_enabled
        self.gateway_enabled = gateway_enabled
        self.tproxy_enabled = tproxy_enabled
        self.local_key_provider_enabled = local_key_provider_enabled
        self.key_provider = key_provider
        self.key_provider_id = key_provider_id
        self.allowed_envs = allowed_envs
        self.no_instance_id = no_instance_id
        self.secure_time = secure_time
        self.storage_discard = storage_discard
        self.requirements = (
            Requirements(**requirements)
            if isinstance(requirements, dict)
            else requirements
        )
        if isinstance(requirements, dict) and self.requirements is not None:
            self.requirements._explicit_nulls = {
                key
                for key in (
                    "health_check",
                    "ephemeral_data_disk",
                    "unsafe_allow_disk_migration",
                    "gpu_policy",
                )
                if key in requirements and requirements[key] is None
            }
        self.bash_script = bash_script
        self.pre_launch_script = pre_launch_script
        self._explicit_nulls: set[str] = set()

        # Keep public extras writable as attributes, but never let a manifest
        # field replace a method or become part of the object's private state.
        self._reserved_fields: Dict[str, Any] = {}
        for key, value in kwargs.items():
            if key.startswith("_") or hasattr(type(self), key):
                self._reserved_fields[key] = value
            else:
                setattr(self, key, value)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary representation."""
        result = dict(self._reserved_fields)

        # Add all attributes that are not None
        for attr_name in dir(self):
            if not attr_name.startswith("_") and not callable(getattr(self, attr_name)):
                value = getattr(self, attr_name)
                if value is not None:
                    if isinstance(value, (DockerConfig, Requirements)):
                        result[attr_name] = value.to_dict()
                    else:
                        # Handle special float values
                        if isinstance(value, float):
                            if value != value:  # NaN check
                                result[attr_name] = None
                            elif value == float("inf") or value == float("-inf"):
                                result[attr_name] = None
                            else:
                                result[attr_name] = value
                        else:
                            result[attr_name] = value

        for field in getattr(self, "_explicit_nulls", ()):
            if getattr(self, field, None) is None:
                result[field] = None
        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AppCompose":
        """Create AppCompose from dictionary.

        The caller's dictionary is left alone. The nested fields below are
        popped rather than read, and popping the argument made this destructive:
        hashing the same dictionary twice returned two different digests,
        because the second call no longer saw ``docker_config`` or
        ``requirements``. Silent, and the digest is what gets whitelisted on
        chain.
        """
        data = dict(data)
        if "runner" not in data:
            raise ValueError("app_compose.runner is required")
        explicit_nulls = {
            key
            for key, value in data.items()
            if value is None
            and key not in ("snapshotter", "requirements", "init_script")
        }

        # Handle docker_config
        docker_config = data.pop("docker_config", None)

        # Handle requirements
        requirements = data.pop("requirements", None)

        processed_data = data

        runner = processed_data.pop("runner")
        result = cls(
            runner=runner,
            docker_config=docker_config,
            requirements=requirements,
            **processed_data,
        )
        result._explicit_nulls = explicit_nulls
        return result


def sort_object(obj: Any) -> Any:
    """Recursively sort object keys lexicographically.

    This is crucial for deterministic JSON.stringify.
    """
    if obj is None:
        return obj
    elif isinstance(obj, list):
        return [sort_object(item) for item in obj]
    elif isinstance(obj, dict):
        return {key: sort_object(value) for key, value in sorted(obj.items())}
    else:
        return obj


def preprocess_app_compose(app_compose: AppCompose) -> AppCompose:
    """Preprocess app compose by removing conflicting fields based on runner."""
    # Create a copy
    data = app_compose.to_dict()

    if data.get("runner") == "bash" and "docker_compose_file" in data:
        del data["docker_compose_file"]
    elif (
        data.get("runner") in ("docker-compose", "nerdctl-compose")
        and "bash_script" in data
    ):
        del data["bash_script"]

    if "pre_launch_script" in data and not data["pre_launch_script"]:
        del data["pre_launch_script"]

    return AppCompose.from_dict(data)


def to_deterministic_json(app_compose: AppCompose) -> str:
    """Serialize to deterministic JSON following cross-language standards.

    - Recursively sorts object keys lexicographically
    - Compact output (no spaces)
    - Handles special values (NaN, Infinity) by converting them to null
    - UTF-8 encoding (default in Python)
    """
    data = sort_object(app_compose.to_dict())

    def convert_special_values(obj: Any) -> Any:
        """Convert NaN and Infinity to null for deterministic output."""
        if isinstance(obj, float):
            if obj != obj:  # NaN check
                return None
            if obj == float("inf") or obj == float("-inf"):
                return None
        return obj

    def json_serializer(obj: Any) -> Any:
        """Handle special float values during JSON serialization."""
        return convert_special_values(obj)

    # Convert special values recursively
    def process_data(obj: Any) -> Any:
        if isinstance(obj, dict):
            return {key: process_data(value) for key, value in obj.items()}
        elif isinstance(obj, list):
            return [process_data(item) for item in obj]
        else:
            return convert_special_values(obj)

    processed_data = process_data(data)
    return json.dumps(processed_data, separators=(",", ":"), ensure_ascii=False)


def get_compose_hash(
    app_compose: Union[AppCompose, Dict[str, Any]], normalize: bool = False
) -> str:
    """Calculate SHA256 hash of app compose configuration.

    This is not a Rust round-trip: SDKs preserve input presence and form,
    without adding Rust defaults, retaining empty lists and the input form of
    init_script. The hash matches the deployed/on-chain hash only when those
    exact bytes are deployed.

    Numeric edge cases differ across SDKs: Go and JavaScript lose precision
    for swap_size values above 2^53, while Python emits 2.0 where they emit 2.

    Args:
        app_compose: AppCompose object or dictionary
        normalize: Whether to preprocess the compose (remove conflicting fields)

    Returns:
        str: SHA256 hash as hex string

    """
    if isinstance(app_compose, dict):
        app_compose = AppCompose.from_dict(app_compose)

    if normalize:
        app_compose = preprocess_app_compose(app_compose)

    manifest_str = to_deterministic_json(app_compose)
    return hashlib.sha256(manifest_str.encode("utf-8")).hexdigest()
