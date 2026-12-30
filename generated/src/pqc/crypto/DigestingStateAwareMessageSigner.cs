namespace Org.BouncyCastle.Pqc.Crypto;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using IDigest = Org.BouncyCastle.Crypto.IDigest;

/*
 * Implements the sign and verify functions for a Signature Scheme using a hash function to allow processing of large messages.
 * <p>
 *  This class can be used with algorithms where the state associated with the private key changes as each signature is
 *  generated. Calling getUpdatedPrivateKey() will recover the private key that can be used to initialize a signer
 *  next time around.
 * </p>
 */
public partial class DigestingStateAwareMessageSigner : DigestingMessageSigner {
	private readonly IStateAwareMessageSigner signer;

	public DigestingStateAwareMessageSigner(IStateAwareMessageSigner messSigner, IDigest messDigest) : base(messSigner, messDigest) {
		this.signer = messSigner;
	}

	/*
	 * Return the current version of the private key with the updated state.
	 * <p>
	 * <b>Note:</b> calling this method will effectively disable the Signer from being used for further
	 *  signature generation without another call to init().
	 * </p>
	 * @return an updated private key object, which can be used for later signature generation.
	 */
	public virtual AsymmetricKeyParameter GetUpdatedPrivateKey() {
		return signer.GetUpdatedPrivateKey();
	}
}
