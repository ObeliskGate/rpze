# -*- coding: utf_8 -*-
"""
检查随机数公开接口的静态类型, 不执行 check().
"""
from typing import assert_type

from rpze.rnd import RndHook, RndHooks, UuidRndHook, UuidRndMap
from rpze.rp_extend import Controller, ObjUuid
from rpze.structs import BowlingDirection, GarlicDirection, TiedZombieWalkingMode


def check(
    controller: Controller,
    uuid: ObjUuid,
    dynamic_hook: UuidRndHook,
    fallback: str,
) -> None:
    """通过公开导入路径检查字面量和动态 hook 的类型推导."""
    rnd = RndHooks(controller)
    assert_type(rnd[UuidRndHook.PLANT_KERNEL_BUTTER], UuidRndMap[bool])
    assert_type(rnd[UuidRndHook.PLANT_KERNEL_BUTTER, uuid], bool)
    assert_type(rnd[UuidRndHook.PLANT_KERNEL_BUTTER][uuid], bool)
    assert_type(rnd[UuidRndHook.ZOMBIE_JACK_EARLY_EXPLOSION], UuidRndMap[bool])
    assert_type(rnd[UuidRndHook.ZOMBIE_GARLIC_DIRECTION], UuidRndMap[GarlicDirection])
    assert_type(rnd[UuidRndHook.ZOMBIE_GARLIC_DIRECTION, uuid], GarlicDirection)
    assert_type(rnd[UuidRndHook.PLANT_BOWLING_DIRECTION], UuidRndMap[BowlingDirection])
    assert_type(rnd[UuidRndHook.PLANT_BOWLING_DIRECTION, uuid], BowlingDirection)
    assert_type(rnd[UuidRndHook.TIED_ZOMBIE_WALK_ANIM], UuidRndMap[TiedZombieWalkingMode])
    assert_type(rnd[UuidRndHook.TIED_ZOMBIE_WALK_ANIM, uuid], TiedZombieWalkingMode)
    assert_type(rnd[UuidRndHook.ZOMBIE_SPEED_NORMAL], UuidRndMap[float])
    assert_type(rnd[UuidRndHook.ZOMBIE_SPEED_NORMAL, uuid], float)
    assert_type(rnd[UuidRndHook.PLANT_ATTACK_INTERVAL], UuidRndMap[int])
    assert_type(rnd[UuidRndHook.PLANT_ATTACK_INTERVAL, uuid], int)
    assert_type(rnd[RndHook.BOARD_ACTIVATION_RATIO], float)
    assert_type(rnd[RndHook.BOARD_WAVE_COUNTDOWN], int)

    assert_type(UuidRndMap(controller, UuidRndHook.PLANT_KERNEL_BUTTER), UuidRndMap[bool])
    assert_type(UuidRndMap(controller, UuidRndHook.PLANT_ATTACK_INTERVAL), UuidRndMap[int])
    assert_type(UuidRndMap(controller, UuidRndHook.ZOMBIE_SPEED_NORMAL), UuidRndMap[float])
    assert_type(UuidRndMap(controller, UuidRndHook.ZOMBIE_GARLIC_DIRECTION), UuidRndMap[GarlicDirection])
    assert_type(UuidRndMap(controller, UuidRndHook.PLANT_BOWLING_DIRECTION), UuidRndMap[BowlingDirection])
    assert_type(UuidRndMap(controller, UuidRndHook.TIED_ZOMBIE_WALK_ANIM), UuidRndMap[TiedZombieWalkingMode])
    assert_type(
        UuidRndMap(controller, dynamic_hook),
        UuidRndMap[int | float | bool | GarlicDirection | BowlingDirection | TiedZombieWalkingMode],
    )
    assert_type(
        rnd[dynamic_hook],
        UuidRndMap[bool]
        | UuidRndMap[int]
        | UuidRndMap[float]
        | UuidRndMap[GarlicDirection]
        | UuidRndMap[BowlingDirection]
        | UuidRndMap[TiedZombieWalkingMode],
    )

    assert_type(rnd.get((UuidRndHook.PLANT_KERNEL_BUTTER, uuid)), bool | None)
    assert_type(rnd.get((UuidRndHook.PLANT_KERNEL_BUTTER, uuid), fallback), bool | str)
    assert_type(rnd.get((UuidRndHook.ZOMBIE_GARLIC_DIRECTION, uuid)), GarlicDirection | None)
    assert_type(rnd.get((UuidRndHook.ZOMBIE_GARLIC_DIRECTION, uuid), fallback), GarlicDirection | str)
    assert_type(rnd.get((UuidRndHook.PLANT_BOWLING_DIRECTION, uuid)), BowlingDirection | None)
    assert_type(rnd.get((UuidRndHook.PLANT_BOWLING_DIRECTION, uuid), fallback), BowlingDirection | str)
    assert_type(rnd.get((UuidRndHook.TIED_ZOMBIE_WALK_ANIM, uuid)), TiedZombieWalkingMode | None)
    assert_type(rnd.get((UuidRndHook.TIED_ZOMBIE_WALK_ANIM, uuid), fallback), TiedZombieWalkingMode | str)
    assert_type(rnd.get((UuidRndHook.ZOMBIE_SPEED_NORMAL, uuid)), float | None)
    assert_type(rnd.get((UuidRndHook.ZOMBIE_SPEED_NORMAL, uuid), fallback), float | str)
    assert_type(rnd.get((UuidRndHook.PLANT_ATTACK_INTERVAL, uuid)), int | None)
    assert_type(rnd.get((UuidRndHook.PLANT_ATTACK_INTERVAL, uuid), fallback), int | str)
    assert_type(rnd.get(RndHook.BOARD_ACTIVATION_RATIO), float | None)
    assert_type(rnd.get(RndHook.BOARD_ACTIVATION_RATIO, fallback), float | str)
    assert_type(rnd.get(RndHook.BOARD_WAVE_COUNTDOWN), int | None)
    assert_type(rnd.get(RndHook.BOARD_WAVE_COUNTDOWN, fallback), int | str)

    rnd[UuidRndHook.PLANT_KERNEL_BUTTER, uuid] = True
    rnd[UuidRndHook.ZOMBIE_GARLIC_DIRECTION, uuid] = GarlicDirection.DOWN
    rnd[UuidRndHook.PLANT_BOWLING_DIRECTION, uuid] = BowlingDirection.UP
    rnd[UuidRndHook.TIED_ZOMBIE_WALK_ANIM, uuid] = TiedZombieWalkingMode.ARM_HANG
    rnd[UuidRndHook.ZOMBIE_SPEED_NORMAL, uuid] = 1.0
    rnd[UuidRndHook.PLANT_ATTACK_INTERVAL, uuid] = 7
    rnd[RndHook.BOARD_ACTIVATION_RATIO] = 0.6
    rnd[RndHook.BOARD_WAVE_COUNTDOWN] = 100
    rnd.set((UuidRndHook.PLANT_KERNEL_BUTTER, uuid), False)
    rnd.set((UuidRndHook.ZOMBIE_GARLIC_DIRECTION, uuid), GarlicDirection.UP)
    rnd.set((UuidRndHook.PLANT_BOWLING_DIRECTION, uuid), BowlingDirection.DOWN)
    rnd.set((UuidRndHook.TIED_ZOMBIE_WALK_ANIM, uuid), TiedZombieWalkingMode.ARM_SWING)
    rnd.set((UuidRndHook.ZOMBIE_SPEED_NORMAL, uuid), 2.0)
    rnd.set((UuidRndHook.PLANT_ATTACK_INTERVAL, uuid), 14)
    rnd.set(RndHook.BOARD_ACTIVATION_RATIO, 0.5)
    rnd.set(RndHook.BOARD_WAVE_COUNTDOWN, 200)
