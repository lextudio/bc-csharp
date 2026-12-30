namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/*
 * An interface for different encoding formats for DSA signatures.
 */
public partial interface IDsaEncoding {
	/*
	 * Decode the (r, s) pair of a DSA signature.
	 *
	 * @param n the order of the group that r, s belong to.
	 * @param encoding an encoding of the (r, s) pair of a DSA signature.
	 * @return the (r, s) of a DSA signature, stored in an array of exactly two elements, r followed by s.
	 * @throws IOException
	 */
	BigInteger[] Decode(BigInteger n, byte[] encoding);

	/*
	 * Encode the (r, s) pair of a DSA signature.
	 *
	 * @param n the order of the group that r, s belong to.
	 * @param r the r value of a DSA signature.
	 * @param s the s value of a DSA signature.
	 * @return an encoding of the DSA signature given by the provided (r, s) pair.
	 * @throws IOException
	 */
	byte[] Encode(BigInteger n, BigInteger r, BigInteger s);
}
