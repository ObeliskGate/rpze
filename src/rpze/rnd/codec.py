# -*- coding: utf_8 -*-
"""
随机数返回值与上层配置值的转换
"""
from enum import Enum
from math import isfinite
import struct

from ..rp_extend import RndHook, UuidRndHook
from ..structs.plant import BowlingDirection
from ..structs.zombie import GarlicDirection, TiedZombieWalkingMode
from .hooks import _BOOL_HOOKS, _FLOAT_HOOKS, validate_hook
from .values import RndValue


def encode_value(hook: UuidRndHook | RndHook, value: object) -> int | float:
    """
    将上层配置值转换为底层随机数.

    Args:
        hook: 决定值类型和编码的随机数 hook
        value: 与 hook 匹配的布尔值, 游戏枚举或数值. 数值使用 int32 或有限 float32 范围
    Returns:
        底层接受的整数或浮点数
    Raises:
        TypeError: hook 或 value 类型不符
        ValueError: 数值超出范围, 浮点值非有限, 或行走模式为 DANCE
        NotImplementedError: hook 为 BOARD_LOOT
    """
    validate_hook(hook)
    match hook:
        case _ if hook in _BOOL_HOOKS:
            if type(value) is not bool:
                raise TypeError("this hook requires bool")
            return 0 if value else 1
        case UuidRndHook.ZOMBIE_GARLIC_DIRECTION:
            if not isinstance(value, GarlicDirection):
                raise TypeError("this hook requires GarlicDirection")
            return 0 if value is GarlicDirection.DOWN else 1
        case UuidRndHook.PLANT_BOWLING_DIRECTION:
            if not isinstance(value, BowlingDirection):
                raise TypeError("this hook requires BowlingDirection")
            return 0 if value is BowlingDirection.DOWN else 1
        case UuidRndHook.TIED_ZOMBIE_WALK_ANIM:
            if not isinstance(value, TiedZombieWalkingMode):
                raise TypeError("this hook requires TiedZombieWalkingMode")
            if value is TiedZombieWalkingMode.DANCE:
                raise ValueError("DANCE cannot be selected by the walking random hook")
            return 0 if value is TiedZombieWalkingMode.ARM_HANG else 1
    if isinstance(value, (bool, Enum)):
        raise TypeError("numeric hooks do not accept bool or Enum")
    if hook in _FLOAT_HOOKS:
        if not isinstance(value, (int, float)):
            raise TypeError("this hook requires int or float")
        try:
            number = float(value)
            if not isfinite(number):
                raise ValueError("value must be finite")
            rounded = struct.unpack("=f", struct.pack("=f", number))[0]
        except (OverflowError, struct.error) as exc:
            raise ValueError("value is outside finite float32 range") from exc
        if not isfinite(rounded):
            raise ValueError("value is outside finite float32 range")
        return number
    if not isinstance(value, int):
        raise TypeError("this hook requires int")
    if not -(2**31) <= value < 2**31:
        raise ValueError("value is outside int32 range")
    return value


def _decode_bit(value: int | float) -> int:
    if type(value) is not int or value not in (0, 1):
        raise ValueError("noncanonical raw semantic RND value")
    return value


def decode_value(hook: UuidRndHook | RndHook, value: int | float) -> RndValue:
    """
    将底层随机数还原为上层配置值.

    Args:
        hook: 决定结果类型和编码的随机数 hook
        value: 底层读出的整数或浮点数. 布尔和枚举类 hook 的编码为整数 0 或 1
    Returns:
        对应的布尔值, 游戏枚举或数值
    Raises:
        TypeError: hook 或数值类型不符
        ValueError: 语义编码无效, 或数值非有限或超出范围
        NotImplementedError: hook 为 BOARD_LOOT
    """
    validate_hook(hook)
    match hook:
        case _ if hook in _BOOL_HOOKS:
            return _decode_bit(value) == 0
        case UuidRndHook.ZOMBIE_GARLIC_DIRECTION:
            return GarlicDirection.DOWN if _decode_bit(value) == 0 else GarlicDirection.UP
        case UuidRndHook.PLANT_BOWLING_DIRECTION:
            return BowlingDirection.DOWN if _decode_bit(value) == 0 else BowlingDirection.UP
        case UuidRndHook.TIED_ZOMBIE_WALK_ANIM:
            return TiedZombieWalkingMode.ARM_HANG if _decode_bit(value) == 0 else TiedZombieWalkingMode.ARM_SWING
        case _:
            return encode_value(hook, value)
