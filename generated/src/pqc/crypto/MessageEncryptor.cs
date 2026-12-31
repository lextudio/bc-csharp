namespace Org.BouncyCastle.Pqc.Crypto;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;

/// <summary>Base interface for a PQC encryption algorithm.</summary>
public partial interface IMessageEncryptor {
	/// <param name="forEncrypting">
	/// true if we are encrypting a signature, false
	/// otherwise.
	/// </param>
	/// <param name="param">key parameters for encryption or decryption.</param>
	void Init(bool forEncrypting, ICipherParameters param);

	/// <param name="message">the message to be signed.</param>
	byte[] MessageEncrypt(byte[] message);

	/// <param name="cipher">the cipher text of the message</param>
	/// <exception cref="InvalidCipherTextException"></exception>
	byte[] MessageDecrypt(byte[] cipher);
}
