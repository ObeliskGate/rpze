# -*- coding: utf_8 -*-
"""
单 hook 视图和单项随机数配置的统一入口.
"""
from typing import TypeVar, cast, overload

from ..rp_extend import Controller, ObjUuid, RndHook, UuidRndHook
from ..structs.plant import BowlingDirection
from ..structs.zombie import GarlicDirection, TiedZombieWalkingMode
from .codec import decode_value, encode_value
from .hooks import (
    BoolUuidHook,
    BowlingUuidHook,
    FloatGlobalHook,
    FloatUuidHook,
    GarlicUuidHook,
    IntGlobalHook,
    IntUuidHook,
    WalkingUuidHook,
    validate_hook,
    validate_uuid,
    validate_uuid_hook,
)
from .mapping import UuidRndMap
from .values import ConfigKey, RndValue

_UuidMaps = (
    UuidRndMap[bool]
    | UuidRndMap[int]
    | UuidRndMap[float]
    | UuidRndMap[GarlicDirection]
    | UuidRndMap[BowlingDirection]
    | UuidRndMap[TiedZombieWalkingMode]
)
_BoolKey = tuple[BoolUuidHook, ObjUuid]
_IntKey = tuple[IntUuidHook, ObjUuid] | IntGlobalHook
_FloatKey = tuple[FloatUuidHook, ObjUuid] | FloatGlobalHook
_GarlicKey = tuple[GarlicUuidHook, ObjUuid]
_BowlingKey = tuple[BowlingUuidHook, ObjUuid]
_WalkingKey = tuple[WalkingUuidHook, ObjUuid]
D = TypeVar("D")


def _config_key(key: object) -> ConfigKey:
    match key:
        case RndHook():
            validate_hook(key)
            return key
        case (raw_hook, uuid) if isinstance(key, tuple):
            hook = validate_uuid_hook(raw_hook)
            return hook, validate_uuid(hook, uuid)
        case _:
            raise TypeError("configuration key must be RndHook or (UuidRndHook, ObjUuid)")


class RndHooks:
    """
    游戏随机数配置.

    rnd[hook][uuid] 和 rnd[hook, uuid] 操作同一个精确项.
    对于 UuidRndHook, rnd[hook] 返回映射视图. 对于 RndHook, rnd[hook] 读取单项配置.
    在控制器处于 prepared 状态时读写配置.

    黄油和小丑早爆使用 bool, True 表示黄油或早爆.
    行走随机数可选择 ARM_SWING 或 ARM_HANG. 数值配置表示随机函数的返回值.
    """

    def __init__(self, controller: Controller) -> None:
        """
        创建随机数配置管理器.

        Args:
            controller: 存放随机数配置的控制器
        """
        self._controller = controller
        self._views: dict[UuidRndHook, _UuidMaps] = {}

    def _view(self, hook: UuidRndHook) -> _UuidMaps:
        view = self._views.get(hook)
        if view is None:
            # The hook fixes exactly one semantic specialization. Only bindings
            # are cached; configuration always remains in the Controller.
            view = cast(_UuidMaps, UuidRndMap(self._controller, hook))
            self._views[hook] = view
        return view

    @overload
    def __getitem__(self, key: BoolUuidHook) -> UuidRndMap[bool]: ...

    @overload
    def __getitem__(self, key: IntUuidHook) -> UuidRndMap[int]: ...

    @overload
    def __getitem__(self, key: FloatUuidHook) -> UuidRndMap[float]: ...

    @overload
    def __getitem__(self, key: GarlicUuidHook) -> UuidRndMap[GarlicDirection]: ...

    @overload
    def __getitem__(self, key: BowlingUuidHook) -> UuidRndMap[BowlingDirection]: ...

    @overload
    def __getitem__(self, key: WalkingUuidHook) -> UuidRndMap[TiedZombieWalkingMode]: ...

    @overload
    def __getitem__(self, key: UuidRndHook) -> _UuidMaps: ...

    @overload
    def __getitem__(self, key: _BoolKey) -> bool: ...

    @overload
    def __getitem__(self, key: _IntKey) -> int: ...

    @overload
    def __getitem__(self, key: _FloatKey) -> float: ...

    @overload
    def __getitem__(self, key: _GarlicKey) -> GarlicDirection: ...

    @overload
    def __getitem__(self, key: _BowlingKey) -> BowlingDirection: ...

    @overload
    def __getitem__(self, key: _WalkingKey) -> TiedZombieWalkingMode: ...

    @overload
    def __getitem__(self, key: ConfigKey) -> RndValue: ...

    def __getitem__(self, key: UuidRndHook | ConfigKey) -> _UuidMaps | RndValue:
        """
        获取 hook 视图或读取一个配置值.

        Args:
            key: UuidRndHook, (UuidRndHook, ObjUuid) 或 RndHook
        Returns:
            传入 UuidRndHook 时返回映射视图, 其余两种键返回配置值
        Raises:
            KeyError: 指定的单项配置不存在
        """
        if isinstance(key, UuidRndHook):
            return self._view(validate_uuid_hook(key))
        key = _config_key(key)
        if isinstance(key, tuple):
            hook, uuid = key
            return self._view(hook)[uuid]
        value = self._controller.rnd_get(key)
        if value is None:
            raise KeyError(key)
        return decode_value(key, value)

    @overload
    def __setitem__(self, key: _BoolKey, value: bool) -> None: ...

    @overload
    def __setitem__(self, key: _IntKey, value: int) -> None: ...

    @overload
    def __setitem__(self, key: _FloatKey, value: float) -> None: ...

    @overload
    def __setitem__(self, key: _GarlicKey, value: GarlicDirection) -> None: ...

    @overload
    def __setitem__(self, key: _BowlingKey, value: BowlingDirection) -> None: ...

    @overload
    def __setitem__(self, key: _WalkingKey, value: TiedZombieWalkingMode) -> None: ...

    @overload
    def __setitem__(self, key: ConfigKey, value: RndValue) -> None: ...

    def __setitem__(self, key: ConfigKey, value: RndValue) -> None:
        """
        设置单项配置.

        Args:
            key: RndHook 或 (UuidRndHook, ObjUuid)
            value: 与 hook 匹配的配置值, 不接受 None
        Raises:
            TypeError: 键或值类型不匹配
            ValueError: UUID 或配置值无效
        """
        key = _config_key(key)
        if isinstance(key, tuple):
            hook, uuid = key
            self._controller.rnd_uuid_set(hook, uuid, encode_value(hook, value))
        else:
            self._controller.rnd_set(key, encode_value(key, value))

    def __delitem__(self, key: ConfigKey) -> None:
        """
        删除单项配置.

        Args:
            key: RndHook 或 (UuidRndHook, ObjUuid)
        Raises:
            KeyError: 指定的单项配置不存在
        """
        key = _config_key(key)
        if isinstance(key, tuple):
            hook, uuid = key
            del self._view(hook)[uuid]
        elif not self.remove(key):
            raise KeyError(key)

    @overload
    def get(self, key: _BoolKey) -> bool | None: ...

    @overload
    def get(self, key: _BoolKey, default: D) -> bool | D: ...

    @overload
    def get(self, key: _IntKey) -> int | None: ...

    @overload
    def get(self, key: _IntKey, default: D) -> int | D: ...

    @overload
    def get(self, key: _FloatKey) -> float | None: ...

    @overload
    def get(self, key: _FloatKey, default: D) -> float | D: ...

    @overload
    def get(self, key: _GarlicKey) -> GarlicDirection | None: ...

    @overload
    def get(self, key: _GarlicKey, default: D) -> GarlicDirection | D: ...

    @overload
    def get(self, key: _BowlingKey) -> BowlingDirection | None: ...

    @overload
    def get(self, key: _BowlingKey, default: D) -> BowlingDirection | D: ...

    @overload
    def get(self, key: _WalkingKey) -> TiedZombieWalkingMode | None: ...

    @overload
    def get(self, key: _WalkingKey, default: D) -> TiedZombieWalkingMode | D: ...

    @overload
    def get(self, key: ConfigKey) -> RndValue | None: ...

    @overload
    def get(self, key: ConfigKey, default: D) -> RndValue | D: ...

    def get(self, key: ConfigKey, default: D | None = None) -> RndValue | D | None:
        """
        查询单项配置, 缺失时返回调用方提供的回退值.

        Args:
            key: RndHook 或 (UuidRndHook, ObjUuid)
            default: 查询不到该项时的回退值, 不使用 hook 的默认值
        Returns:
            已配置的值或 default
        """
        key = _config_key(key)
        try:
            return self[key]
        except KeyError:
            return default

    @overload
    def set(self, key: _BoolKey, value: bool) -> None: ...

    @overload
    def set(self, key: _IntKey, value: int) -> None: ...

    @overload
    def set(self, key: _FloatKey, value: float) -> None: ...

    @overload
    def set(self, key: _GarlicKey, value: GarlicDirection) -> None: ...

    @overload
    def set(self, key: _BowlingKey, value: BowlingDirection) -> None: ...

    @overload
    def set(self, key: _WalkingKey, value: TiedZombieWalkingMode) -> None: ...

    @overload
    def set(self, key: ConfigKey, value: RndValue) -> None: ...

    def set(self, key: ConfigKey, value: RndValue) -> None:
        """
        设置单项配置, 等同于 rnd[key] = value.

        Args:
            key: RndHook 或 (UuidRndHook, ObjUuid)
            value: 与 hook 匹配的值, 不接受 None
        Raises:
            TypeError: 键或值类型不匹配
            ValueError: UUID 或配置值无效
        """
        self[key] = value

    def remove(self, key: ConfigKey) -> bool:
        """
        删除单项配置.

        Args:
            key: RndHook 或 (UuidRndHook, ObjUuid)
        Returns:
            删除成功返回 True, 未配置时返回 False
        """
        key = _config_key(key)
        if isinstance(key, tuple):
            hook, uuid = key
            return self._view(hook).remove(uuid)
        if self._controller.rnd_get(key) is None:
            return False
        self._controller.rnd_set(key, None)
        return True

    def __contains__(self, key: object) -> bool:
        """
        查询单项配置是否存在.

        Args:
            key: RndHook 或 (UuidRndHook, ObjUuid)
        Returns:
            指定的单项配置存在时返回 True, 否则返回 False
        """
        key = _config_key(key)
        if isinstance(key, tuple):
            hook, uuid = key
            return uuid in self._view(hook)
        return self._controller.rnd_get(key) is not None

    def enabled(self, hook: UuidRndHook | RndHook) -> bool:
        """
        查询 hook 是否存在配置.

        Args:
            hook: 带或不带 UUID 的随机数调用点
        Returns:
            有单项配置或默认值时返回 True, 否则返回 False
        """
        return self._controller.rnd_enabled(validate_hook(hook))

    def reset(self, hook: UuidRndHook | RndHook | None = None) -> None:
        """
        重置随机数配置, 包括 UUID hook 的精确项和默认值.

        Args:
            hook: 指定要重置的 hook. 为 None 时清除全部底层配置, 包括 BOARD_LOOT
        """
        self._controller.rnd_clear(None if hook is None else validate_hook(hook))
