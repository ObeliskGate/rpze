from ..structs.game_board import get_board
from ..structs.zombie import TiedZombieWalkingMode, Zombie


def get_tied_zombie_walking_mode(zombie: Zombie) -> TiedZombieWalkingMode:
    """
    根据身体动画的起始帧识别穿领带僵尸的行走模式.

    Args:
        zombie: 当前关卡中具有身体动画的领带僵尸
    Returns:
        摆臂行走 (ARM_SWING), 垂臂行走 (ARM_HANG) 或舞步 (DANCE)
    Raises:
        PvzStatusError: 当前游戏没有 Board
        ValueError: 身体动画的起始帧不对应上述模式
    """
    ctler = zombie.controller
    rlist = get_board(ctler).reanimation_list
    reanim = rlist.find(zombie.m_body_reanim_id)

    match reanim.m_frame_start:
        case 44:
            return TiedZombieWalkingMode.ARM_SWING
        case 91:
            return TiedZombieWalkingMode.ARM_HANG
        case 454:
            return TiedZombieWalkingMode.DANCE
        case _:
            raise ValueError(f"Unknown walking mode for zombie with reanim frame start {reanim.m_frame_start}")


def get_current_speed(zombie: Zombie) -> float:
    """
    拿到僵尸当前的速度参数

    Args:
        zombie: 要获得参数的僵尸
    Returns:
        速度参数
    """
    ctler = zombie.controller
    rlist = get_board(ctler).reanimation_list
    reanim = rlist.find(zombie.m_body_reanim_id)
    return reanim.get_track_velocity()
