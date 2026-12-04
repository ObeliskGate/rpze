# -*- coding: utf_8 -*-
"""
共享内存中精确 UUID 配置的可变映射.
"""
from collections.abc import Iterator, MutableMapping
from typing import Generic, TypeVar, cast, overload

from ..rp_extend import Controller, ObjUuid, UuidRndHook
from ..structs.plant import BowlingDirection
from ..structs.zombie import GarlicDirection, TiedZombieWalkingMode
from .codec import decode_value, encode_value
from .hooks import (
    BoolUuidHook,
    BowlingUuidHook,
    FloatUuidHook,
    GarlicUuidHook,
    IntUuidHook,
    WalkingUuidHook,
    validate_uuid,
    validate_uuid_hook,
)
from .values import RndValue

V = TypeVar("V", bound=RndValue)


class UuidRndMap(MutableMapping[ObjUuid, V], Generic[V]):
    """
    单个 UUID hook 的精确配置映射.

    在控制器处于 prepared 状态时读写配置, 支持尚未分配的 UUID.
    映射只包含精确项, 用 resolve() 查询带默认值的结果.
    迭代使用键快照, items() 在遍历时读取值.

    Attributes:
        controller: 绑定的控制器, 只读
        hook: 绑定的 UUID hook, 只读
        enabled: 是否存在精确项或默认值, 只读
    """

    @overload
    def __init__(self: "UuidRndMap[bool]", controller: Controller, hook: BoolUuidHook) -> None: ...

    @overload
    def __init__(self: "UuidRndMap[int]", controller: Controller, hook: IntUuidHook) -> None: ...

    @overload
    def __init__(self: "UuidRndMap[float]", controller: Controller, hook: FloatUuidHook) -> None: ...

    @overload
    def __init__(self: "UuidRndMap[GarlicDirection]", controller: Controller, hook: GarlicUuidHook) -> None: ...

    @overload
    def __init__(self: "UuidRndMap[BowlingDirection]", controller: Controller, hook: BowlingUuidHook) -> None: ...

    @overload
    def __init__(self: "UuidRndMap[TiedZombieWalkingMode]", controller: Controller, hook: WalkingUuidHook) -> None: ...

    @overload
    def __init__(self: "UuidRndMap[RndValue]", controller: Controller, hook: UuidRndHook) -> None: ...

    def __init__(self, controller: Controller, hook: UuidRndHook) -> None:
        """
        绑定控制器和 UUID hook.

        Args:
            controller: 存放随机数配置的控制器
            hook: 该映射对应的 UuidRndHook 成员
        """
        self._hook = validate_uuid_hook(hook)
        self._controller = controller

    @property
    def controller(self) -> Controller:
        """绑定的控制器."""
        return self._controller

    @property
    def hook(self) -> UuidRndHook:
        """绑定的 UUID hook."""
        return self._hook

    def __getitem__(self, uuid: ObjUuid) -> V:
        """
        读取精确配置.

        Args:
            uuid: 与 hook 对象类型匹配的 UUID
        Returns:
            指定 UUID 的配置值
        Raises:
            KeyError: 没有该 UUID 的精确配置
        """
        uuid = validate_uuid(self._hook, uuid)
        value = self._controller.rnd_uuid_get(self._hook, uuid)
        if value is None:
            raise KeyError(uuid)
        return cast(V, decode_value(self._hook, value))

    def __setitem__(self, uuid: ObjUuid, value: V) -> None:
        """
        设置精确配置, 保留默认值.

        Args:
            uuid: 与 hook 对象类型匹配的 UUID
            value: 与 hook 匹配的配置值
        Raises:
            TypeError: UUID 类型或值类型不匹配
            ValueError: UUID 或配置值无效
        """
        uuid = validate_uuid(self._hook, uuid)
        encoded = encode_value(self._hook, value)
        self._controller.rnd_uuid_set(self._hook, uuid, encoded)

    def __delitem__(self, uuid: ObjUuid) -> None:
        """
        删除精确配置.

        Args:
            uuid: 要删除配置的对象 UUID
        Raises:
            KeyError: 没有该 UUID 的精确配置
        """
        if not self.remove(uuid):
            raise KeyError(uuid)

    def __iter__(self) -> Iterator[ObjUuid]:
        """返回当前精确配置的 UUID 键快照的迭代器."""
        return iter(self._controller.rnd_uuid_keys(self._hook))

    def __len__(self) -> int:
        """返回精确配置的条数, 不计默认值."""
        return self._controller.rnd_uuid_count(self._hook)

    def __contains__(self, uuid: object) -> bool:
        """
        查询精确配置是否存在.

        Args:
            uuid: 与 hook 对象类型匹配的 UUID
        Returns:
            有该 UUID 的精确配置时返回 True, 否则返回 False
        """
        uuid = validate_uuid(self._hook, uuid)
        return self._controller.rnd_uuid_get(self._hook, uuid) is not None

    def clear(self) -> None:
        """清空精确配置, 保留默认值."""
        self._controller.rnd_uuid_clear(self._hook)

    def set(self, uuid: ObjUuid, value: V) -> None:
        """
        设置精确配置, 等同于 view[uuid] = value.

        Args:
            uuid: 要配置的对象 UUID
            value: 与 hook 匹配的值, 不接受 None
        Raises:
            TypeError: UUID 类型或值类型不匹配
            ValueError: UUID 或配置值无效
        """
        self[uuid] = value

    def remove(self, uuid: ObjUuid) -> bool:
        """
        删除精确配置.

        Args:
            uuid: 要删除配置的对象 UUID
        Returns:
            有该项并删除时返回 True, 否则返回 False
        """
        uuid = validate_uuid(self._hook, uuid)
        return self._controller.rnd_uuid_remove(self._hook, uuid)

    def set_default(self, value: V) -> None:
        """
        设置 hook 的默认值, 不影响已有精确配置.

        Args:
            value: 没有精确配置时使用的值, 不接受 None
        Raises:
            TypeError: 值类型与 hook 不匹配
            ValueError: 配置值超出该 hook 的取值范围
        """
        self._controller.rnd_uuid_set_default(self._hook, encode_value(self._hook, value))

    def get_default(self) -> V | None:
        """
        读取 hook 的默认值.

        Returns:
            已配置的默认值, 未配置时返回 None
        """
        value = self._controller.rnd_uuid_get_default(self._hook)
        return None if value is None else cast(V, decode_value(self._hook, value))

    def remove_default(self) -> bool:
        """
        删除默认值.

        Returns:
            删除成功返回 True, 没有默认值时返回 False
        """
        if self._controller.rnd_uuid_get_default(self._hook) is None:
            return False
        self._controller.rnd_uuid_set_default(self._hook, None)
        return True

    def resolve(self, uuid: ObjUuid) -> V | None:
        """
        优先查询精确配置, 其次查询默认值.

        Args:
            uuid: 要查询的对象 UUID
        Returns:
            精确配置或默认值, 两者均未配置时返回 None
        """
        uuid = validate_uuid(self._hook, uuid)
        value = self._controller.rnd_uuid_get(self._hook, uuid)
        return self.get_default() if value is None else cast(V, decode_value(self._hook, value))

    @property
    def enabled(self) -> bool:
        """是否存在精确项或默认值."""
        return self._controller.rnd_enabled(self._hook)

    def reset(self) -> None:
        """清空精确配置和默认值."""
        self._controller.rnd_clear(self._hook)
