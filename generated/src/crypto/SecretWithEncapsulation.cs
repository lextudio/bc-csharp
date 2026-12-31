namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>Interface describing secret with encapsulation details.</summary>
public partial interface ISecretWithEncapsulation : Destroyable {
	/// <summary>Return the secret associated with the encapsulation.</summary>
	/// <value>the secret the encapsulation is for.</value>
	byte[] Secret { get; }

	/// <summary>Return the data that carries the secret in its encapsulated form.</summary>
	/// <value>the encapsulation of the secret.</value>
	byte[] Encapsulation { get; }
}
