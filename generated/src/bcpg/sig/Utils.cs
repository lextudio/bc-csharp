namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

internal partial class Utilities {
	/// <summary>
	/// Convert the given boolean value into a one-entry byte array, where true is represented by a 1 and false is a 0.
	/// mentioned in https://github.com/bcgit/bc-java/pull/1575/
	/// </summary>
	/// <returns>byte array</returns>
	internal static byte[] BooleanToByteArray(bool value) {
		byte[] data = new byte[1];
		if (value) {
			data[0] = 1;
		}
		return data;
	}

	/// <summary>
	/// Convert a one-entry byte array into a boolean.
	/// If the byte array doesn't have one entry, or if this entry is neither a 0 nor 1, this method throws an
	/// <c>IllegalArgumentException</c>.
	/// A 1 is translated into true, a 0 into false.
	/// </summary>
	/// <param name="bytes">byte array</param>
	/// <returns>boolean</returns>
	internal static bool BooleanFromByteArray(byte[] bytes) {
		if (bytes.Length != 1) {
			throw new System.InvalidOperationException("Byte array has unexpected length. Expected length 1, got " + bytes.Length);
		}
		if (bytes[0] == 0) {
			return false;
		}
		else if (bytes[0] == 1) {
			return true;
		}
		else {
			throw new System.InvalidOperationException("Unexpected byte value for boolean encoding: " + (sbyte)bytes[0]);
		}
	}

	/// <summary>
	/// Check that the given subpacket body is the four octets RFC 9580 defines a time field as, so that
	/// <c>timeFromBytes(byte[])</c> cannot fail once the subpacket has been constructed.
	/// </summary>
	/// <param name="data">subpacket body</param>
	/// <returns>data</returns>
	internal static byte[] CheckTimeData(byte[] data) {
		if (data.Length != 4) {
			throw new System.InvalidOperationException("Malformed data length. Expected 4, got " + data.Length);
		}
		return data;
	}

	/// <summary>
	/// Check that the given subpacket body is the single "zero or one" octet RFC 9580 defines a flag
	/// field as, so that <c>booleanFromByteArray(byte[])</c> cannot fail once the subpacket has been constructed.
	/// </summary>
	/// <param name="data">subpacket body</param>
	/// <returns>data</returns>
	internal static byte[] CheckBooleanData(byte[] data) {
		if (data.Length != 1) {
			throw new System.InvalidOperationException("Malformed data length. Expected 1, got " + data.Length);
		}
		if (data[0] != 0 && data[0] != 1) {
			throw new System.ArgumentException("Unexpected byte value for boolean encoding: " + (sbyte)data[0]);
		}
		return data;
	}

	internal static long TimeFromBytes(byte[] bytes) {
		if (bytes.Length != 4) {
			throw new System.InvalidOperationException("Byte array has unexpected length. Expected length 4, got " + bytes.Length);
		}
		return Pack.BigEndianToInt(bytes, 0) & 0xFFFFFFFFL;
		// time is unsigned
	}

	internal static byte[] TimeToBytes(long t) {
		return Pack.IntToBigEndian((int)t);
	}
}
