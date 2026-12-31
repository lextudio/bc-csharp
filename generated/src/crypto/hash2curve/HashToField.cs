namespace Org.BouncyCastle.Crypto.Hash2curve;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;

/// <summary>Generic implementation of hash to field</summary>
/// <remarks>
/// <para>
/// This implementation is restricted to hashing to a field where the field being hashed to is
/// derived from an Elliptic curve
/// </para><para>
/// The HashToField function can be used to hash to any field such as a scalar field (group order)
/// This implementation is not suitable for such cases as described in more detail in the
/// GenericOPRFHashToScalar function. Instead, this class is strictly used to implement HashToField
/// when hashing is done to curve order as this is the way the function is used in
/// HashToEllipticCurve operations.</para>
/// </remarks>
public partial class HashToField {
	protected readonly byte[] dst;

	protected readonly ECCurve curve;

	protected readonly IMessageExpansion messageExpansion;

	/// <summary>Security parameter for the suite</summary>
	protected int L;

	protected int m;

	protected BigInteger p;

	/// <summary>Constructs a new instance of the HashToCurveField class.</summary>
	/// <param name="dst">
	/// The domain separation tag, used to separate different domains of usage to ensure
	/// distinct use cases do not produce the same output for the same input.
	/// </param>
	/// <param name="curve">The elliptic curve from which the field to hash to is derived.</param>
	/// <param name="messageExpansion">
	/// The mechanism for expanding input messages, ensuring the required
	/// cryptographic properties for subsequent field hashing.
	/// </param>
	/// <param name="L">
	/// The security parameter for the suite, determining the byte length of individual elements
	/// used in the computation.
	/// </param>
	/// <remarks>
	/// This constructor allows the creation of a hash-to-field mechanism tied to an elliptic curve, with
	/// parameters specifying domain separation, message expansion mechanics, security level, and the
	/// count of resulting field elements.
	/// </remarks>
	public HashToField(byte[] dst, ECCurve curve, IMessageExpansion messageExpansion, int L) {
		this.dst = dst;
		this.curve = curve;
		this.L = L;
		this.messageExpansion = messageExpansion;
		this.p = curve.Field.Characteristic;
		this.m = curve.Field.Dimension;
	}

	/// <summary>
	/// Processes the input message and hashes it into a multidimensional array of elements in a finite
	/// field derived from an elliptic curve. The hashing mechanism leverages message expansion and
	/// modular arithmetic to ensure cryptographic security.
	/// </summary>
	/// <param name="message">The input message to be hashed into field elements.</param>
	/// <param name="count">The number of resulting field elements to be produced during the hashing process.</param>
	/// <returns>
	/// A two-dimensional array of BigInteger, where each entry represents a field element
	/// derived from the input message.
	/// </returns>
	public virtual BigInteger[][] Process(byte[] message, int count) {
		int byteLen = count * this.m * this.L;
		byte[] uniformBytes = this.messageExpansion.ExpandMessage(message, this.dst, byteLen);
		BigInteger[][] u = Arrays.New<BigInteger>(count, this.m);
		for (int i = 0; i < count; i++) {
			BigInteger[] e = new BigInteger[this.m];
			for (int j = 0; j < this.m; j++) {
				int elmOffset = this.L * (j + i * this.m);
				byte[] tv = global::Org.BouncyCastle.Utilities.Arrays.CopyOfRange(uniformBytes, elmOffset, elmOffset + this.L);
				e[j] = H2cUtils.Os2ip(tv).Mod(this.p);
			}
			u[i] = e;
		}
		return u;
	}
}
