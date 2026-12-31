namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>An interface for different encoding formats for DSA signatures.</summary>
public partial interface IDsaEncoding {
	/// <summary>Decode the (r, s) pair of a DSA signature.</summary>
	/// <param name="n">the order of the group that r, s belong to.</param>
	/// <param name="encoding">an encoding of the (r, s) pair of a DSA signature.</param>
	/// <returns>the (r, s) of a DSA signature, stored in an array of exactly two elements, r followed by s.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	BigInteger[] Decode(BigInteger n, byte[] encoding);

	/// <summary>Encode the (r, s) pair of a DSA signature.</summary>
	/// <param name="n">the order of the group that r, s belong to.</param>
	/// <param name="r">the r value of a DSA signature.</param>
	/// <param name="s">the s value of a DSA signature.</param>
	/// <returns>an encoding of the DSA signature given by the provided (r, s) pair.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	byte[] Encode(BigInteger n, BigInteger r, BigInteger s);
}
