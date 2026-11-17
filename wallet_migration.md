# Wallet Account Migration

This guide moves XPQ from one wallet account to another. Both accounts use the
current 16-byte account salt. It does not migrate program assets or change the
wallet mnemonic.

## Salt and account IDs

- An account salt is exactly 16 bytes, shown as 32 hexadecimal characters.
- Each distinct salt derives a separate Program ID from the wallet's existing
  mnemonic and signature scheme.
- A Program ID remains 32 bytes (64 hexadecimal characters); this is separate
  from the account salt length.
- Keep a backup of every salt you choose. The mnemonic does not recover a
  manually chosen salt.

## Requirements

You need the wallet file containing the mnemonic and source account salt, a
16-byte destination salt, and access to a running node RPC endpoint. Confirm
that the source account has enough available XPQ to cover the transfer amount,
miner fee, and protocol burn.

## Create or select the destination account

Generate a destination account with a random 16-byte salt:

```sh
wallet account-add --wallet wallet.dat
```

Or choose a specific salt. Supply exactly 32 hexadecimal characters:

```sh
wallet account-add --salt DESTINATION_SALT_HEX32 --wallet wallet.dat
```

Record the destination Program ID shown by the wallet. You can list recorded
accounts and select one with:

```sh
wallet accounts --wallet wallet.dat
wallet account-use --salt DESTINATION_SALT_HEX32 --wallet wallet.dat
```

## Transfer XPQ

Use the normal XPQ send flow to transfer from the source account to the
destination Program ID. The wallet searches its recorded 16-byte accounts for
spendable inputs and calculates the miner fee and protocol burn. For example:

```sh
wallet sign-spend \
  --to DESTINATION_PROGRAM_ID \
  --amount 1.25 \
  --wallet wallet.dat \
  --rpc 127.0.0.1:6666
```

The amount is the XPQ delivered to the destination. Check that the wallet's
available source balance also covers the fee and protocol burn. Use `--offline`
to print the signed transaction instead of submitting it; the node RPC is still
needed to select inputs and calculate fees.

The transfer is authorized by the source account's recorded 16-byte salt. The
destination account is derived from its own 16-byte salt. Program assets are
not included; move them with their asset transfer flow.

## Related documentation

- [Wallet usage](wallet/README.md)
- [Program identity and ownership](docs/OWNERSHIP.md)
- [Signature schemes](docs/SIGNATURE_SCHEMES.md)
