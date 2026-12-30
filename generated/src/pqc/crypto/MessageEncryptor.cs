namespace Org.BouncyCastle.Pqc.Crypto;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/*
 * Base interface for a PQC encryption algorithm.
 */
public partial interface IMessageEncryptor {
	/*
	 *
	 * @param forEncrypting true if we are encrypting a signature, false
	 * otherwise.
	 * @param param key parameters for encryption or decryption.
	 */
	void Init(bool forEncrypting, ICipherParameters param);

	/*
	 *
	 * @param message the message to be signed.
	 */
	byte[] MessageEncrypt(byte[] message);

	/*
	 *
	 * @param cipher the cipher text of the message
	 * @throws InvalidCipherTextException
	 */
	byte[] MessageDecrypt(byte[] cipher);
}
