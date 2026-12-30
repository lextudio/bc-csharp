namespace Org.BouncyCastle.Asn1.X9;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;

/*
 * A class which converts integers to byte arrays, allowing padding and calculations
 * to be done according the the filed size of the curve or field element involved.
 */
public partial class X9IntegerConverter {
	/*
	 * Return the curve's field size in bytes.
	 *
	 * @param c the curve of interest.
	 * @return the field size in bytes (rounded up).
	 */
	public static int GetByteLength(ECCurve c) {
		return c.FieldElementEncodingLength;
	}

	/*
	 * Return the field element's field size in bytes.
	 *
	 * @param fe the field element of interest.
	 * @return the field size in bytes (rounded up).
	 */
	public static int GetByteLength(ECFieldElement fe) {
		return fe.GetEncodedLength();
	}

	/*
	 * Convert an integer to a byte array, ensuring it is exactly qLength long.
	 *
	 * @param s the integer to be converted.
	 * @param qLength the length
	 * @return the resulting byte array.
	 */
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
