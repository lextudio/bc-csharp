namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

/// <summary>Utility class that provides padding addition and removal for PGP session keys.</summary>
public partial class PgpPad {
	private PgpPad() {
	}

	public static byte[] PadSessionData(byte[] sessionInfo) {
		return PadSessionData(sessionInfo, true);
	}

	public static byte[] PadSessionData(byte[] sessionInfo, bool obfuscate) {
		int length = sessionInfo.Length;
		int paddedLength = ((length >>> 3) + 1) << 3;
		if (obfuscate) {
			paddedLength = JavaMath.Max(40, paddedLength);
		}
		int padCount = paddedLength - length;
		byte padByte = (byte)padCount;
		byte[] result = new byte[paddedLength];
		JavaSystem.Arraycopy(sessionInfo, 0, result, 0, length);
		for (int i = length; i < paddedLength; ++i) {
			result[i] = padByte;
		}
		return result;
	}

	public static byte[] UnpadSessionData(byte[] encoded) {
		int paddedLength = encoded.Length;
		if (paddedLength < 8) {
			// otherwise encoded[-1] below; the checks further down already require a positive
			// multiple of eight, they just cannot be reached for an empty input
			throw new PgpException("bad padding found in session data");
		}
		byte padByte = encoded[paddedLength - 1];
		int padCount = padByte & 0xFF;
		int length = paddedLength - padCount;
		int last = length - 1;
		int diff = 0;
		for (int i = 0; i < paddedLength; ++i) {
			int mask = (last - i) >> 31;
			diff |= ((sbyte)padByte ^ (sbyte)encoded[i]) & mask;
		}
		diff |= paddedLength & 7;
		diff |= (40 - paddedLength) >> 31;
		// a pad count past the end makes every mask above -1, so a uniform buffer passes the
		// consistency check and reaches new byte[negative]; fold it in rather than testing it
		diff |= length >> 31;
		if (diff != 0) {
			throw new PgpException("bad padding found in session data");
		}
		byte[] result = new byte[length];
		JavaSystem.Arraycopy(encoded, 0, result, 0, length);
		return result;
	}
}
