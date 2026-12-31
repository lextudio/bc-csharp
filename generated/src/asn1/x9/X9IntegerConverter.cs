namespace Org.BouncyCastle.Asn1.X9;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;

/// <summary>
/// A class which converts integers to byte arrays, allowing padding and calculations
/// to be done according the the filed size of the curve or field element involved.
/// </summary>
public partial class X9IntegerConverter {
	/// <summary>Return the curve's field size in bytes.</summary>
	/// <param name="c">the curve of interest.</param>
	/// <returns>the field size in bytes (rounded up).</returns>
	public static int GetByteLength(ECCurve c) {
		return c.FieldElementEncodingLength;
	}

	/// <summary>Return the field element's field size in bytes.</summary>
	/// <param name="fe">the field element of interest.</param>
	/// <returns>the field size in bytes (rounded up).</returns>
	public static int GetByteLength(ECFieldElement fe) {
		return fe.EncodedLength;
	}

	/// <summary>Convert an integer to a byte array, ensuring it is exactly qLength long.</summary>
	/// <param name="s">the integer to be converted.</param>
	/// <param name="qLength">the length</param>
	/// <returns>the resulting byte array.</returns>
	public static byte[] IntegerToBytes(BigInteger s, int qLength) {
		byte[] bytes = s.ToByteArray();
		if (qLength < bytes.Length) {
			byte[] tmp = new byte[qLength];
			JavaSystem.Arraycopy(bytes, bytes.Length - tmp.Length, tmp, 0, tmp.Length);
			return tmp;
		}
		else if (qLength > bytes.Length) {
			byte[] tmp = new byte[qLength];
			JavaSystem.Arraycopy(bytes, 0, tmp, tmp.Length - bytes.Length, bytes.Length);
			return tmp;
		}
		return bytes;
	}
}
