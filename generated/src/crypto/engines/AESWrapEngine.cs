namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// an implementation of the AES Key Wrapper from the NIST Key Wrap
/// Specification.
/// </summary>
/// <remarks>
/// For further details see: <see href="https://csrc.nist.gov/encryption/kms/key-wrap.pdf">https://csrc.nist.gov/encryption/kms/key-wrap.pdf</see>.
/// </remarks>
public partial class AesWrapEngine : Rfc3394WrapEngine {
	/// <summary>Create a regular AESWrapEngine specifying the encrypt for wrapping, decrypt for unwrapping.</summary>
	public AesWrapEngine() : base(AesEngine.NewInstance()) {
	}

	/// <summary>
	/// Create an AESWrapEngine where the underlying cipher is (optionally) set to decrypt for wrapping, encrypt for unwrapping.
	/// </summary>
	/// <param name="useReverseDirection">true if underlying cipher should be used in decryption mode, false otherwise.</param>
	public AesWrapEngine(bool useReverseDirection) : base(AesEngine.NewInstance(), useReverseDirection) {
	}
}
