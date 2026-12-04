# -*- coding: utf_8 -*-
"""
随机数 hook 的分类与参数校验.
"""
from typing import Literal

from ..rp_extend import OBJ_UUID_SLOT_COUNT, ObjType, ObjUuid, RndHook, UuidRndHook

BoolUuidHook = Literal[
    UuidRndHook.ZOMBIE_JACK_EARLY_EXPLOSION,
    UuidRndHook.PLANT_KERNEL_BUTTER,
]
IntUuidHook = Literal[
    UuidRndHook.ZOMBIE_JACK_COUNTDOWN,
    UuidRndHook.ZOMBIE_SPAWN_OTHER,
    UuidRndHook.ZOMBIE_SPAWN_POLE,
    UuidRndHook.ZOMBIE_SPAWN_ZAMBONI,
    UuidRndHook.ZOMBIE_SPAWN_CATAPULT,
    UuidRndHook.ZOMBIE_SPAWN_GARGANTUAR,
    UuidRndHook.ZOMBIE_JALAPENO_COUNTDOWN,
    UuidRndHook.ZOMBIE_BUNGEE_HEIGHT,
    UuidRndHook.ZOMBIE_DANCER_SLIDE,
    UuidRndHook.ZOMBIE_YETI_ESCAPE,
    UuidRndHook.ZOMBIE_POGO_INITIAL,
    UuidRndHook.ZOMBIE_FREEZE_FIRST,
    UuidRndHook.ZOMBIE_FREEZE_REPEAT,
    UuidRndHook.PLANT_PRODUCTION_INITIAL,
    UuidRndHook.PLANT_PRODUCTION_INTERVAL,
    UuidRndHook.PLANT_ATTACK_INITIAL,
    UuidRndHook.PLANT_ATTACK_INTERVAL,
]
FloatUuidHook = Literal[
    UuidRndHook.ZOMBIE_SPEED_JACK,
    UuidRndHook.ZOMBIE_SPEED_LADDER,
    UuidRndHook.ZOMBIE_SPEED_DOLPHIN,
    UuidRndHook.ZOMBIE_SPEED_NORMAL,
]
GarlicUuidHook = Literal[UuidRndHook.ZOMBIE_GARLIC_DIRECTION]
BowlingUuidHook = Literal[UuidRndHook.PLANT_BOWLING_DIRECTION]
WalkingUuidHook = Literal[UuidRndHook.TIED_ZOMBIE_WALK_ANIM]
IntGlobalHook = Literal[
    RndHook.BOARD_WAVE_COUNTDOWN,
    RndHook.BOARD_SUN_INTERVAL,
    RndHook.CHALLENGE_IZE_PLANT_REDUCTION,
]
FloatGlobalHook = Literal[RndHook.BOARD_ACTIVATION_RATIO]

_PLANT_HOOKS = frozenset({
    UuidRndHook.PLANT_KERNEL_BUTTER,
    UuidRndHook.PLANT_BOWLING_DIRECTION,
    UuidRndHook.PLANT_PRODUCTION_INITIAL,
    UuidRndHook.PLANT_PRODUCTION_INTERVAL,
    UuidRndHook.PLANT_ATTACK_INITIAL,
    UuidRndHook.PLANT_ATTACK_INTERVAL,
})
_BOOL_HOOKS = frozenset({
    UuidRndHook.ZOMBIE_JACK_EARLY_EXPLOSION,
    UuidRndHook.PLANT_KERNEL_BUTTER,
})
_FLOAT_HOOKS = frozenset({
    UuidRndHook.ZOMBIE_SPEED_JACK,
    UuidRndHook.ZOMBIE_SPEED_LADDER,
    UuidRndHook.ZOMBIE_SPEED_DOLPHIN,
    UuidRndHook.ZOMBIE_SPEED_NORMAL,
    RndHook.BOARD_ACTIVATION_RATIO,
})


def validate_hook(hook: object) -> UuidRndHook | RndHook:
    """
    校验上层接口支持的 hook.

    Args:
        hook: 要校验的 hook 枚举成员
    Returns:
        传入的 UuidRndHook 或 RndHook 成员
    Raises:
        TypeError: hook 不是这两种枚举的成员
        NotImplementedError: hook 为 BOARD_LOOT
    """
    if not isinstance(hook, (UuidRndHook, RndHook)):
        raise TypeError("hook must be UuidRndHook or RndHook")
    if hook is RndHook.BOARD_LOOT:
        raise NotImplementedError("BOARD_LOOT is not supported by the high-level RND API")
    return hook


def validate_uuid_hook(hook: object) -> UuidRndHook:
    """
    校验带 UUID 的 hook.

    Args:
        hook: 要校验的 hook 枚举成员
    Returns:
        传入的 UuidRndHook 成员
    Raises:
        TypeError: hook 不是 UuidRndHook 成员
        NotImplementedError: hook 为 BOARD_LOOT
    """
    validate_hook(hook)
    if not isinstance(hook, UuidRndHook):
        raise TypeError("hook must be UuidRndHook")
    return hook


def validate_uuid(hook: UuidRndHook, uuid: object) -> ObjUuid:
    """
    校验 UUID 是否可用于指定 hook.

    Args:
        hook: 决定目标对象类型的 UUID hook
        uuid: 要校验的对象 UUID, 可以是尚未分配的 UUID
    Returns:
        传入的 ObjUuid
    Raises:
        TypeError: uuid 不是 ObjUuid, 或对象类型与 hook 不匹配
        ValueError: UUID 计数为 0, 或槽位超出 UUID 跟踪范围
    """
    if not isinstance(uuid, ObjUuid):
        raise TypeError("key must be ObjUuid")
    target = ObjType.PLANT if hook in _PLANT_HOOKS else ObjType.ZOMBIE
    if uuid.type != target:
        raise TypeError(f"{hook.name} requires a {target.name} UUID")
    if uuid.uuid_cnt == 0 or not 0 <= uuid.index < OBJ_UUID_SLOT_COUNT:
        raise ValueError("UUID must have a nonzero counter and a tracked slot index")
    return uuid
