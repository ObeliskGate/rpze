# -*- coding: utf_8 -*-
"""
随机数配置值和配置键的内部类型别名.
"""
from ..rp_extend import ObjUuid, RndHook, UuidRndHook
from ..structs.plant import BowlingDirection
from ..structs.zombie import GarlicDirection, TiedZombieWalkingMode

RndValue = int | float | bool | GarlicDirection | BowlingDirection | TiedZombieWalkingMode
ConfigKey = RndHook | tuple[UuidRndHook, ObjUuid]
