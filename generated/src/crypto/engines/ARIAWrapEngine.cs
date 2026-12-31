namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// an implementation of the ARIA Key Wrapper from the NIST Key Wrap
/// Specification.
/// </summary>
/// <remarks>
/// For further details see: <see href="https://csrc.nist.gov/encryption/kms/key-wrap.pdf">https://csrc.nist.gov/encryption/kms/key-wrap.pdf</see>.
/// </remarks>
public partial class AriaWrapEngine : Rfc3394WrapEngine {
	/// <summary>Create a regular ARIAWrapEngine specifying the encrypt for wrapping, decrypt for unwrapping.</summary>
	public AriaWrapEngine() : base(new AriaEngine()) {
	}

	/// <summary>
	/// Create an ARIAWrapEngine where the underlying cipher is set to decrypt for wrapping, encrypt for unwrapping.
	/// </summary>
	/// <param name="useReverseDirection">true if underlying cipher should be used in decryption mode, false otherwise.</param>
	public AriaWrapEngine(bool useReverseDirection) : base(new AriaEngine(), useReverseDirection) {
	}
}
