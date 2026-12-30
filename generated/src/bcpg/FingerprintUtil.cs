namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public partial class FingerprintUtilities {
	/*
	 * Derive a key-id from the given key fingerprint.
	 * This method can derive key-ids from v4, v5 (LibrePGP) and v6 keys.
	 * For keys with other versions (2,3) it will return 0.
	 *
	 * @param keyVersion version of the key
	 * @param fingerprint fingerprint of the key
	 * @return derived key-id
	 */
	public static long KeyIDFromFingerprint(int keyVersion, byte[] fingerprint) {
		switch (keyVersion) {
		case PublicKeyPacket.Version4:
			return KeyIDFromV4Fingerprint(fingerprint);
		case PublicKeyPacket.LibrePgp5:
			return KeyIDFromLibrePgpFingerprint(fingerprint);
		case PublicKeyPacket.Version6:
			return KeyIDFromV6Fingerprint(fingerprint);
		default:
			return 0;
		}
	}

	/*
	 * Derive a 64 bit key-id from a version 6 OpenPGP fingerprint.
	 * For v6 keys, the key-id corresponds to the left-most 8 octets of the fingerprint.
	 *
	 * @param v6Fingerprint 32 byte fingerprint
	 * @return key-id
	 */
	public static long KeyIDFromV6Fingerprint(byte[] v6Fingerprint) {
		return LongFromLeftMostBytes(v6Fingerprint);
	}

	/*
	 * Derive a 64 bit key-id from a version 5 LibrePGP fingerprint.
	 * For such keys, the key-id corresponds to the left-most 8 octets of the fingerprint.
	 *
	 * @param v5Fingerprint 32 byte fingerprint
	 * @return key-id
	 */
	public static long KeyIDFromLibrePgpFingerprint(byte[] v5Fingerprint) {
		return LongFromLeftMostBytes(v5Fingerprint);
	}

	/*
	 * Derive a 64 bit key-id from a version 4 OpenPGP fingerprint.
	 * For v4 keys, the key-id corresponds to the right-most 8 octets of the fingerprint.
	 *
	 * @param v4Fingerprint 20 byte fingerprint
	 * @return key-id
	 */
	public static long KeyIDFromV4Fingerprint(byte[] v4Fingerprint) {
		return LongFromRightMostBytes(v4Fingerprint);
	}

	/*
	 * Convert the left-most 8 bytes from the given array to a long.
	 *
	 * @param bytes bytes
	 * @return long
	 */
	public static long LongFromLeftMostBytes(byte[] bytes) {
		return ReadKeyID(bytes);
	}

	/*
	 * Convert the right-most 8 bytes from the given array to a long.
	 *
	 * @param bytes bytes
	 * @return long
	 */
	public static long LongFromRightMostBytes(byte[] bytes) {
		return ReadKeyID(bytes, bytes.Length - 8);
	}

	/*
	 * Read a key-ID from the first 8 octets of the given byte array.
	 * @param bytes byte array
	 * @return key-ID
	 */
	public static long ReadKeyID(byte[] bytes) {
		return ReadKeyID(bytes, 0);
	}

	/*
	 * Read a key-ID from 8 octets of the given byte array starting at offset.
	 * @param bytes byte array
	 * @param offset offset
	 * @return key-ID
	 */
	public static long ReadKeyID(byte[] bytes, int offset) {
		if (bytes.Length < 8) {
			throw new System.ArgumentException("Byte array MUST contain at least 8 bytes");
		}
		return Pack.BigEndianToLong(bytes, offset);
	}

	/*
	 * Write the key-ID encoded as 8 octets to the given byte array, starting at index offset.
	 * @param keyID keyID
	 * @param bytes byte array
	 * @param offset starting offset
	 */
	public static void WriteKeyID(long keyID, byte[] bytes, int offset) {
		if (bytes.Length - offset < 8) {
			throw new System.ArgumentException("Not enough space to write key-ID to byte array.");
		}
		Pack.LongToBigEndian(keyID, bytes, offset);
	}

	/*
	 * Write the key-ID to the first 8 octets of the given byte array.
	 * @param keyID keyID
	 * @param bytes byte array
	 */
	public static void WriteKeyID(long keyID, byte[] bytes) {
		WriteKeyID(keyID, bytes, 0);
	}

	public static string PrettifyFingerprint(byte[] fingerprint) {
		// -DM Hex.toHexString
		char[] hex = Hex.ToHexString(fingerprint).ToUpperCase(Locale.GetDefault()).ToCharArray();
		StringBuilder sb = new StringBuilder();
		switch (hex.Length) {
		case 32:
			// v3 keys
			for (int i = 0; i < 4; i++) {
				sb.Append(hex, i * 4, 4).Append(' ');
			}
			sb.Append(' ');
			for (int i = 4; i < 7; i++) {
				sb.Append(hex, i * 4, 4).Append(' ');
			}
			sb.Append(hex, 28, 4);
			return sb.ToString();
		case 40:
			// v4 keys
			for (int i = 0; i <= 4; i++) {
				sb.Append(hex, i * 4, 4).Append(' ');
			}
			sb.Append(' ');
			for (int i = 5; i <= 8; i++) {
				sb.Append(hex, i * 4, 4).Append(' ');
			}
			sb.Append(hex, 36, 4);
			return sb.ToString();
		case 64:
			// v5, v6 keys
			for (int i = 0; i < 4; i++) {
				sb.Append(hex, i * 8, 8).Append(' ');
			}
			sb.Append(' ');
			for (int i = 4; i < 7; i++) {
				sb.Append(hex, i * 8, 8).Append(' ');
			}
			sb.Append(hex, 56, 8);
			return sb.ToString();
		default:
			return Strings.New(hex);
		}
	}
}
