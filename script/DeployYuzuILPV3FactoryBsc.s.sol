// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Script, console} from "forge-std/Script.sol";

import {YuzuILPV3Factory} from "../src/YuzuILPV3Factory.sol";

/**
 * @title DeployYuzuILPV3FactoryBsc
 * @notice Deploys {YuzuILPV3Factory} on BNB Smart Chain (chainId 56) through the canonical
 *         CREATE2 deployer, so the factory address is a pure function of
 *         (FACTORY_SALT, FACTORY_ADMIN, compiler settings) and can be predicted before broadcast.
 *
 * @dev Keyless: the script never reads a private key. The signer comes from the CLI
 *      (`--sender` for a dry run, `--account` / `--ledger` / `--trezor` for a broadcast).
 *      The CREATE2 deployer is permissionless, so any funded account produces the same
 *      address; a Safe can deploy it too by sending the raw `SAFE_TX` printed below.
 *
 *      FACTORY_ADMIN is a constructor argument and therefore part of the init code: it moves
 *      the address. The fleet factory 0x6F66F1f7744043981DF10549F393dffC1ccFB2c2 (Ethereum,
 *      Monad, Pharos, Plasma, Sei, Arbitrum, Robinhood) used FACTORY_ADMIN =
 *      0x7E45A13F8fD70A797B1BF0b6a041A481C7Cd4f99 and FACTORY_SALT = "yuzu.ilp.v3.factory",
 *      built with FOUNDRY_PROFILE=production. Set EXPECTED_FACTORY to make the script refuse
 *      any other outcome.
 *
 * Required env vars:
 *   FACTORY_ADMIN       - receives DEFAULT_ADMIN_ROLE (constructor arg). Nobody holds
 *                         DEPLOYER_ROLE until this address grants it.
 *   FACTORY_SALT        - CREATE2 salt preimage; salt = keccak256(bytes(FACTORY_SALT)).
 *
 * Optional env vars:
 *   EXPECTED_CHAIN_ID   - chain guard (default 56, BSC mainnet; 97 for BSC testnet).
 *   EXPECTED_FACTORY    - abort unless the predicted address equals this one.
 *   FACTORY_DEPLOYER    - intended DEPLOYER_ROLE holder; only logged, with its grant calldata.
 *   PRINT_SAFE_TX       - true to print the raw CREATE2-deployer calldata for a Safe deploy.
 *
 * Dry run (no broadcast, no key):
 *   FOUNDRY_PROFILE=production forge script \
 *     script/DeployYuzuILPV3FactoryBsc.s.sol:DeployYuzuILPV3FactoryBsc \
 *     --fork-url https://bsc-rpc.publicnode.com --sender <deployer> -vvvv
 *
 * Broadcast + BscScan verification (Etherscan V2 API key):
 *   FOUNDRY_PROFILE=production forge script \
 *     script/DeployYuzuILPV3FactoryBsc.s.sol:DeployYuzuILPV3FactoryBsc \
 *     --rpc-url $BSC_RPC_URL --account <keystore> --sender <deployer> \
 *     --broadcast --slow --verify --verifier etherscan \
 *     --verifier-url "https://api.etherscan.io/v2/api?chainid=56" \
 *     --etherscan-api-key $ETHERSCAN_API_KEY -vvvv
 */
contract DeployYuzuILPV3FactoryBsc is Script {
    bytes32 internal constant DEFAULT_ADMIN_ROLE = 0x00;
    bytes32 internal constant DEPLOYER_ROLE = keccak256("DEPLOYER_ROLE");

    function run() external returns (YuzuILPV3Factory factory) {
        uint256 expectedChainId = vm.envOr("EXPECTED_CHAIN_ID", uint256(56));
        address factoryAdmin = vm.envAddress("FACTORY_ADMIN");
        string memory saltPreimage = vm.envString("FACTORY_SALT");
        address expectedFactory = vm.envOr("EXPECTED_FACTORY", address(0));
        address intendedDeployer = vm.envOr("FACTORY_DEPLOYER", address(0));

        require(block.chainid == expectedChainId, "unexpected chain id");
        require(factoryAdmin != address(0), "FACTORY_ADMIN is zero");
        require(bytes(saltPreimage).length != 0, "FACTORY_SALT is empty");
        require(CREATE2_FACTORY.code.length != 0, "CREATE2 deployer missing on this chain");

        bytes32 salt = keccak256(bytes(saltPreimage));
        bytes memory initCode = abi.encodePacked(type(YuzuILPV3Factory).creationCode, abi.encode(factoryAdmin));
        bytes32 initCodeHash = keccak256(initCode);
        address predicted = vm.computeCreate2Address(salt, initCodeHash, CREATE2_FACTORY);

        console.log("=== YuzuILPV3Factory deterministic deploy ===");
        console.log("chain id:          ", block.chainid);
        console.log("sender:            ", msg.sender);
        console.log("sender nonce:      ", vm.getNonce(msg.sender));
        console.log("sender balance:    ", msg.sender.balance);
        console.log("CREATE2 deployer:  ", CREATE2_FACTORY);
        console.log("FACTORY_SALT:      ", saltPreimage);
        console.log("salt:");
        console.logBytes32(salt);
        console.log("FACTORY_ADMIN:     ", factoryAdmin);
        console.log("  code size:       ", factoryAdmin.code.length);
        console.log("init code hash:");
        console.logBytes32(initCodeHash);
        console.log("runtime codehash:");
        console.logBytes32(keccak256(type(YuzuILPV3Factory).runtimeCode));
        console.log("init code bytes:   ", initCode.length);
        console.log("predicted factory: ", predicted);
        console.log("EXPECTED_FACTORY:  ", expectedFactory);
        console.log("FACTORY_DEPLOYER:  ", intendedDeployer);

        if (expectedFactory != address(0)) {
            require(predicted == expectedFactory, "predicted factory != EXPECTED_FACTORY");
        }

        if (vm.envOr("PRINT_SAFE_TX", false)) {
            console.log("SAFE_TX to:        ", CREATE2_FACTORY);
            console.log("SAFE_TX value:      0");
            console.log("SAFE_TX data:");
            console.logBytes(abi.encodePacked(salt, initCode));
        }

        if (predicted.code.length != 0) {
            // CREATE2 binds the address to the init code, and the factory has no immutables,
            // so the runtime must equal this build's runtime; anything else is not our factory.
            require(
                predicted.codehash == keccak256(type(YuzuILPV3Factory).runtimeCode), "foreign code at predicted address"
            );
            console.log("ALREADY DEPLOYED, nothing to broadcast.");
            _logRoles(YuzuILPV3Factory(predicted), factoryAdmin, intendedDeployer);
            return YuzuILPV3Factory(predicted);
        }

        vm.startBroadcast();
        factory = new YuzuILPV3Factory{salt: salt}(factoryAdmin);
        vm.stopBroadcast();

        require(address(factory) == predicted, "deployed address != predicted");
        require(factory.hasRole(DEFAULT_ADMIN_ROLE, factoryAdmin), "FACTORY_ADMIN lacks DEFAULT_ADMIN_ROLE");
        require(!factory.hasRole(DEFAULT_ADMIN_ROLE, msg.sender) || msg.sender == factoryAdmin, "sender got admin");

        console.log("deployed factory:  ", address(factory));
        console.log("runtime codehash:");
        console.logBytes32(address(factory).codehash);
        _logRoles(factory, factoryAdmin, intendedDeployer);
    }

    function _logRoles(YuzuILPV3Factory factory, address factoryAdmin, address intendedDeployer) internal view {
        console.log("FACTORY_ADMIN has DEFAULT_ADMIN_ROLE:", factory.hasRole(DEFAULT_ADMIN_ROLE, factoryAdmin));
        if (intendedDeployer == address(0)) {
            console.log("Next: FACTORY_ADMIN grants DEPLOYER_ROLE before any vault can be spawned.");
            return;
        }
        console.log("FACTORY_DEPLOYER has DEPLOYER_ROLE:  ", factory.hasRole(DEPLOYER_ROLE, intendedDeployer));
        console.log("Next, from FACTORY_ADMIN -> to:", address(factory));
        console.log("grantRole(DEPLOYER_ROLE, FACTORY_DEPLOYER) data:");
        console.logBytes(abi.encodeWithSignature("grantRole(bytes32,address)", DEPLOYER_ROLE, intendedDeployer));
    }
}
