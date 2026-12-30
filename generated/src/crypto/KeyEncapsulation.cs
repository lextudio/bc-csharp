namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * The basic interface for key encapsulation mechanisms.
 * @deprecated use {@link EncapsulatedSecretGenerator} and {@link EncapsulatedSecretExtractor}
 */
public partial interface IKeyEncapsulation {
	/*
	 * Initialise the key encapsulation mechanism.
	 */
	void Init(ICipherParameters param);

	/*
	 * Encapsulate a randomly generated session key.
	 */
	ICipherParameters Encrypt(byte[] @out, int outOff, int keyLen);

	/*
	 * Decapsulate an encapsulated session key.
	 */
	ICipherParameters Decrypt(byte[] @in, int inOff, int inLen, int keyLen);
}
