namespace Org.BouncyCastle.Pqc.Crypto;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using IDigest = Org.BouncyCastle.Crypto.IDigest;

/// <summary>
/// Implements the sign and verify functions for a Signature Scheme using a hash function to allow processing of large messages.
/// </summary>
/// <remarks>
/// This class can be used with algorithms where the state associated with the private key changes as each signature is
///  generated. Calling getUpdatedPrivateKey() will recover the private key that can be used to initialize a signer
///  next time around.
/// </remarks>
public partial class DigestingStateAwareMessageSigner : DigestingMessageSigner {
	private readonly IStateAwareMessageSigner signer;

	public DigestingStateAwareMessageSigner(IStateAwareMessageSigner messSigner, IDigest messDigest) : base(messSigner, messDigest) {
		this.signer = messSigner;
	}

	/// <summary>Return the current version of the private key with the updated state.</summary>
	/// <value>an updated private key object, which can be used for later signature generation.</value>
	/// <remarks>
	/// Note: calling this method will effectively disable the Signer from being used for further
	///  signature generation without another call to init().
	/// </remarks>
	public virtual AsymmetricKeyParameter UpdatedPrivateKey {
		get {
			return signer.UpdatedPrivateKey;
		}
	}
}
