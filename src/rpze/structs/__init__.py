# -*- coding: utf_8 -*-
"""
游戏中的数据结构
"""
# 本 package 中数据结构和 pvz_emulator 命名尽量保持一致

from .plant import BowlingDirection as BowlingDirection
from .zombie import (
    GarlicDirection as GarlicDirection,
    TiedZombieWalkingMode as TiedZombieWalkingMode,
)
from .uuid import predict_uuids as predict_uuids
