namespace Org.BouncyCastle.Pqc.Crypto;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/// <summary>Base interface for a PQC stateful signature algorithm.</summary>
public partial interface IStateAwareMessageSigner : IMessageSigner {
	/// <summary>Return the current version of the private key with the updated state.</summary>
	/// <value>an updated private key object, which can be used for later signature generation.</value>
	/// <remarks>
	/// Note: calling this method will effectively disable the Signer from being used for further
	///  signature generation without another call to init().
	/// </remarks>
	AsymmetricKeyParameter UpdatedPrivateKey { get; }
}
