# -*- coding: utf_8 -*-
"""
离线检查随机数语义转换和数值边界.
"""
from enum import IntEnum
import math
import struct
import unittest

from rpze.rnd import RndHook, UuidRndHook
from rpze.rnd.codec import decode_value, encode_value
from rpze.structs import BowlingDirection, GarlicDirection, TiedZombieWalkingMode


class _IntegerEnum(IntEnum):
    ZERO = 0


class RndValueTests(unittest.TestCase):
    def test_boolean_semantics(self) -> None:
        for hook in (
            UuidRndHook.ZOMBIE_JACK_EARLY_EXPLOSION,
            UuidRndHook.PLANT_KERNEL_BUTTER,
        ):
            for semantic, raw in ((True, 0), (False, 1)):
                with self.subTest(hook=hook, value=semantic):
                    self.assertEqual(encode_value(hook, semantic), raw)
                    self.assertIs(type(encode_value(hook, semantic)), int)
                    self.assertIs(decode_value(hook, raw), semantic)
            for invalid in (0, 1, 0.0, _IntegerEnum.ZERO, None):
                with self.subTest(hook=hook, invalid=invalid):
                    with self.assertRaises(TypeError):
                        encode_value(hook, invalid)

    def test_direction_and_walking_semantics(self) -> None:
        cases = (
            (UuidRndHook.ZOMBIE_GARLIC_DIRECTION, GarlicDirection.DOWN, 0),
            (UuidRndHook.ZOMBIE_GARLIC_DIRECTION, GarlicDirection.UP, 1),
            (UuidRndHook.PLANT_BOWLING_DIRECTION, BowlingDirection.DOWN, 0),
            (UuidRndHook.PLANT_BOWLING_DIRECTION, BowlingDirection.UP, 1),
            (UuidRndHook.TIED_ZOMBIE_WALK_ANIM, TiedZombieWalkingMode.ARM_HANG, 0),
            (UuidRndHook.TIED_ZOMBIE_WALK_ANIM, TiedZombieWalkingMode.ARM_SWING, 1),
        )
        for hook, semantic, raw in cases:
            with self.subTest(hook=hook, value=semantic):
                self.assertEqual(encode_value(hook, semantic), raw)
                self.assertIs(type(encode_value(hook, semantic)), int)
                self.assertIs(decode_value(hook, raw), semantic)
        with self.assertRaises(ValueError):
            encode_value(UuidRndHook.TIED_ZOMBIE_WALK_ANIM, TiedZombieWalkingMode.DANCE)

    def test_semantic_types_cannot_be_interchanged(self) -> None:
        cases = (
            (UuidRndHook.ZOMBIE_GARLIC_DIRECTION, BowlingDirection.UP),
            (UuidRndHook.PLANT_BOWLING_DIRECTION, GarlicDirection.DOWN),
            (UuidRndHook.TIED_ZOMBIE_WALK_ANIM, GarlicDirection.UP),
            (UuidRndHook.PLANT_KERNEL_BUTTER, TiedZombieWalkingMode.ARM_HANG),
        )
        for hook, value in cases:
            with self.subTest(hook=hook, value=value):
                with self.assertRaises(TypeError):
                    encode_value(hook, value)
        for hook in (
            UuidRndHook.ZOMBIE_GARLIC_DIRECTION,
            UuidRndHook.PLANT_BOWLING_DIRECTION,
            UuidRndHook.TIED_ZOMBIE_WALK_ANIM,
        ):
            for invalid in (0, 1, True, 0.0, _IntegerEnum.ZERO):
                with self.subTest(hook=hook, value=invalid):
                    with self.assertRaises(TypeError):
                        encode_value(hook, invalid)

    def test_noncanonical_semantic_encodings(self) -> None:
        for hook in (
            UuidRndHook.ZOMBIE_JACK_EARLY_EXPLOSION,
            UuidRndHook.PLANT_KERNEL_BUTTER,
            UuidRndHook.ZOMBIE_GARLIC_DIRECTION,
            UuidRndHook.PLANT_BOWLING_DIRECTION,
            UuidRndHook.TIED_ZOMBIE_WALK_ANIM,
        ):
            for raw in (2, -1, 2**31 - 1, 0.0, True):
                with self.subTest(hook=hook, raw=raw):
                    with self.assertRaises(ValueError):
                        decode_value(hook, raw)

    def test_none_is_never_a_write_value(self) -> None:
        for hook in (*UuidRndHook, *RndHook):
            if hook is RndHook.BOARD_LOOT:
                continue
            with self.subTest(hook=hook):
                with self.assertRaises(TypeError):
                    encode_value(hook, None)

    def test_int32_boundaries(self) -> None:
        for hook in (
            UuidRndHook.ZOMBIE_JACK_COUNTDOWN,
            UuidRndHook.PLANT_ATTACK_INTERVAL,
            RndHook.BOARD_WAVE_COUNTDOWN,
            RndHook.BOARD_SUN_INTERVAL,
            RndHook.CHALLENGE_IZE_PLANT_REDUCTION,
        ):
            for number in (-(2**31), -1, 0, 1, 2**31 - 1):
                with self.subTest(hook=hook, value=number):
                    self.assertEqual(encode_value(hook, number), number)
                    self.assertEqual(decode_value(hook, number), number)
                    self.assertIs(type(encode_value(hook, number)), int)
            for number in (-(2**31) - 1, 2**31, 10**1000):
                with self.subTest(hook=hook, value=number):
                    with self.assertRaises(ValueError):
                        encode_value(hook, number)
            for invalid in (True, False, 1.0, _IntegerEnum.ZERO, GarlicDirection.UP, "1"):
                with self.subTest(hook=hook, value=invalid):
                    with self.assertRaises(TypeError):
                        encode_value(hook, invalid)

    def test_float32_boundaries(self) -> None:
        maximum = float.fromhex("0x1.fffffep+127")
        for hook in (
            UuidRndHook.ZOMBIE_SPEED_JACK,
            UuidRndHook.ZOMBIE_SPEED_LADDER,
            UuidRndHook.ZOMBIE_SPEED_DOLPHIN,
            UuidRndHook.ZOMBIE_SPEED_NORMAL,
            RndHook.BOARD_ACTIVATION_RATIO,
        ):
            for number in (0, 1, -3, 0.6, maximum, -maximum, 1e-100, -1e-100):
                with self.subTest(hook=hook, value=number):
                    encoded = encode_value(hook, number)
                    self.assertIs(type(encoded), float)
                    self.assertEqual(encoded, float(number))
                    # Storage rounds to float32; decoding preserves that raw value.
                    stored = struct.unpack("=f", struct.pack("=f", encoded))[0]
                    self.assertEqual(decode_value(hook, stored), stored)
                    self.assertTrue(math.isfinite(stored))
            for invalid in (math.nan, math.inf, -math.inf, 1e100, -1e100, 10**1000):
                with self.subTest(hook=hook, value=invalid):
                    with self.assertRaises(ValueError):
                        encode_value(hook, invalid)
            for invalid in (True, False, _IntegerEnum.ZERO, BowlingDirection.UP, "0.5"):
                with self.subTest(hook=hook, value=invalid):
                    with self.assertRaises(TypeError):
                        encode_value(hook, invalid)

    def test_unsupported_hook(self) -> None:
        with self.assertRaises(NotImplementedError):
            encode_value(RndHook.BOARD_LOOT, 0)
        with self.assertRaises(NotImplementedError):
            decode_value(RndHook.BOARD_LOOT, 0)


if __name__ == "__main__":
    unittest.main()
