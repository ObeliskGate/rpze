# -*- coding: utf_8 -*-
"""
游戏随机数配置接口.

UuidRndHook 用于按 UUID 配置, 支持 rnd[hook][uuid] 和 rnd[hook, uuid].
RndHook 用于不带 UUID 的配置, 直接使用 rnd[hook].
带 UUID 的 hook 通过 UuidRndMap 的方法单独设置默认值. 游戏语义枚举从 rpze.structs 导入.
"""
from ..rp_extend import RndHook as RndHook, UuidRndHook as UuidRndHook
from .manager import RndHooks as RndHooks
from .mapping import UuidRndMap as UuidRndMap
