// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Ownable2Step} from "./Ownable2Step.sol";

abstract contract Pausable is Ownable2Step {
    bool public paused;

    error Pausable__Paused();
    error Pausable__NotPaused();

    event Paused(address indexed account);
    event Unpaused(address indexed account);

    constructor(address initialOwner) Ownable2Step(initialOwner) {}

    modifier whenNotPaused() {
        if (paused) revert Pausable__Paused();
        _;
    }

    function pause() external onlyOwner {
        if (paused) revert Pausable__Paused();
        paused = true;
        emit Paused(msg.sender);
    }

    function unpause() external onlyOwner {
        if (!paused) revert Pausable__NotPaused();
        paused = false;
        emit Unpaused(msg.sender);
    }
}
