namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;

public abstract partial class TlsCertificateRole {
	public const int Dh = 1;

	public const int Ecdh = 2;

	public const int RsaEncryption = 3;

	public const int Sm2Encryption = 4;
}
