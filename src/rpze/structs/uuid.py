# -*- coding: utf_8 -*-
"""
只读预测游戏下一批分配的对象 UUID.
"""
from ..basic.exception import PvzStatusError
from ..rp_extend import OBJ_UUID_SLOT_COUNT, HookPosition, ObjType, ObjUuid
from .game_board import GameBoard


def predict_uuids(
    board: GameBoard, obj_type: ObjType, count: int = 1
) -> tuple[ObjUuid, ...]:
    """
    预测下一批分配的对象 UUID.

    在控制器处于 prepared 状态时预测, 随后按顺序分配对象.

    Args:
        board: 当前关卡的 Board
        obj_type: 对象类型, 支持植物, 僵尸, 子弹和场地物件
        count: 预测数量, 为 0 时返回空元组
    Returns:
        按分配顺序排列的 UUID 元组
    Raises:
        TypeError: board, obj_type 或 count 类型不符
        ValueError: count 为负数, 或可用槽位不足或超出 UUID 跟踪范围
        PvzStatusError: 当前场景或对象分配数据不可用
    """
    if not isinstance(board, GameBoard):
        raise TypeError("board must be a GameBoard")
    if not isinstance(obj_type, ObjType) or obj_type not in (
        ObjType.PLANT, ObjType.ZOMBIE, ObjType.PROJECTILE, ObjType.GRID_ITEM
    ):
        raise TypeError("obj_type must be a supported ObjType")
    if not isinstance(count, int) or isinstance(count, bool):
        raise TypeError("count must be an integer, not bool")
    if count < 0:
        raise ValueError("count must be nonnegative")
    if count == 0:
        return ()

    controller = board.controller
    if not controller.hook_connected(HookPosition.MAIN_LOOP):
        raise PvzStatusError("UUID prediction requires a connected MAIN_LOOP hook")
    array = controller.get_obj_array_ptr(obj_type)
    if not array or array != board.base_ptr + obj_type.BOARD_ARRAY_OFFSET:
        raise PvzStatusError("board does not own the current object array")

    block = controller.get_obj_block_ptr(obj_type)
    capacity = controller.get_obj_max_size(obj_type)
    header_block = controller.read_u32(array)
    high_water = controller.read_u32(array + 4)
    header_capacity = controller.read_i32(array + 8)
    head = controller.read_i32(array + 12)
    live = controller.read_i32(array + 16)
    if (
        header_block is None or high_water is None or header_capacity is None
        or head is None or live is None
    ):
        raise PvzStatusError("cannot read the object array header")
    if not block or header_block != block or header_capacity != capacity:
        raise PvzStatusError("object array header disagrees with current metadata")
    if not 0 <= live <= high_water <= capacity or not 0 <= head <= high_water:
        raise PvzStatusError("invalid object array counts or free-list head")
    if count > capacity - live or count > OBJ_UUID_SLOT_COUNT:
        raise ValueError("not enough physical or UUID-tracked slots for prediction")

    counter = controller.get_obj_next_uuid_cnt(obj_type)
    if counter == 0:
        raise PvzStatusError("the next UUID counter is invalid")
    tracked_capacity = min(capacity, OBJ_UUID_SLOT_COUNT)
    stride = obj_type.ITEM_SIZE + 4
    visited: set[int] = set()
    result: list[ObjUuid] = []
    for _ in range(count):
        if live >= capacity:
            raise ValueError("object array physical capacity is exhausted")
        index = head
        if index >= tracked_capacity:
            raise ValueError("predicted slot is outside UUID-tracked capacity")
        if index in visited:
            raise PvzStatusError("cycle in the object array free chain")
        visited.add(index)
        if head < high_water:
            slot_id = controller.read_u32(block + index * stride + obj_type.ITEM_SIZE)
            if slot_id is None:
                raise PvzStatusError("cannot read a free-list slot ID")
            if slot_id >> 16 or not 0 <= slot_id <= high_water:
                raise PvzStatusError("invalid free-list slot ID")
            if slot_id in visited:
                raise PvzStatusError("cycle in the object array free chain")
            head = slot_id
        else:
            # An append slot can contain uninitialized bytes: do not read its ID.
            high_water += 1
            head = high_water
        if controller.get_obj_uuid(obj_type, index):
            raise PvzStatusError("predicted free slot still has a live UUID")
        result.append(ObjUuid(counter, index, obj_type))
        counter = (counter + 1) & 0xffffffff
        if counter == 0:
            counter = 1
        live += 1
    return tuple(result)
