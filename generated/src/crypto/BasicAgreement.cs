namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/*
 * The basic interface that basic Diffie-Hellman implementations
 * conforms to.
 */
public partial interface IBasicAgreement {
	/*
	 * initialise the agreement engine.
	 */
	void Init(ICipherParameters param);

	/*
	 * return the field size for the agreement algorithm in bytes.
	 */
	int GetFieldSize();

	/*
	 * given a public key from a given party calculate the next
	 * message in the agreement sequence.
	 */
	BigInteger CalculateAgreement(ICipherParameters pubKey);
}
