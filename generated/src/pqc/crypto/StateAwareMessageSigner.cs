namespace Org.BouncyCastle.Pqc.Crypto;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/*
 * Base interface for a PQC stateful signature algorithm.
 */
public partial interface IStateAwareMessageSigner : IMessageSigner {
	/*
	 * Return the current version of the private key with the updated state.
	 * <p>
	 * <b>Note:</b> calling this method will effectively disable the Signer from being used for further
	 *  signature generation without another call to init().
	 * </p>
	 * @return an updated private key object, which can be used for later signature generation.
	 */
	AsymmetricKeyParameter GetUpdatedPrivateKey();
}
