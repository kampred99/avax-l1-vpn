// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Dual-rail transfer helper for native DVPN (address(0)) and ERC-20 tokens (e.g., ICTT USDC).
library SafeTransferLib {
    address internal constant NATIVE = address(0);

    error SafeTransfer__NativeFailed(address to, uint256 amount);
    error SafeTransfer__ERC20Failed(address token, address to, uint256 amount);
    error SafeTransfer__ERC20FromFailed(address token, address from, address to, uint256 amount);

    function safeTransfer(address token, address to, uint256 amount) internal {
        if (amount == 0) return;
        if (token == NATIVE) {
            (bool nativeOk,) = to.call{value: amount}("");
            if (!nativeOk) revert SafeTransfer__NativeFailed(to, amount);
            return;
        }
        (bool ok, bytes memory data) = token.call(abi.encodeWithSelector(0xa9059cbb, to, amount));
        if (!ok || (data.length != 0 && !abi.decode(data, (bool)))) {
            revert SafeTransfer__ERC20Failed(token, to, amount);
        }
    }

    function safeTransferFrom(address token, address from, address to, uint256 amount) internal {
        if (amount == 0) return;
        (bool ok, bytes memory data) = token.call(abi.encodeWithSelector(0x23b872dd, from, to, amount));
        if (!ok || (data.length != 0 && !abi.decode(data, (bool)))) {
            revert SafeTransfer__ERC20FromFailed(token, from, to, amount);
        }
    }

    function balanceOf(address token, address account) internal view returns (uint256) {
        if (token == NATIVE) {
            return account.balance;
        }
        (bool ok, bytes memory data) = token.staticcall(abi.encodeWithSelector(0x70a08231, account));
        if (!ok || data.length < 32) return 0;
        return abi.decode(data, (uint256));
    }
}
