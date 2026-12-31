namespace Org.BouncyCastle.Crypto.Agreement.Owl;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>The payload sent/received during the explicit key confirmation stage of the protocol,</summary>
/// <remarks>
/// <para>
/// Both <see cref="OwlClient"/> and <see cref="OwlServer"/> create and send an instance
/// of this payload to the other.
/// The payload to send should be created via
/// <see cref="OwlClient.InitiateKeyConfirmation"/>
/// or <see cref="OwlServer.InitiateKeyConfirmation"/>.
/// </para><para>
/// Both <see cref="OwlClient"/> and <see cref="OwlServer"/> must also validate the payload
/// received from the other.
/// The received payload should be validated via
/// <see cref="OwlClient.ValidateKeyConfirmation"/>
/// <see cref="OwlServer.ValidateKeyConfirmation"/></para>
/// </remarks>
public partial class OwlKeyConfirmation {
	/// <summary>
	/// The id of either <see cref="OwlClient"/> or <see cref="OwlServer"/> who created/sent this payload.
	/// </summary>
	private readonly string id;

	/// <summary>The value of MacTag, as computed by the key confirmation round.</summary>
	private readonly BigInteger macTag;

	/// <summary>Constructor of OwlKeyConfirmation</summary>
	/// <param name="id">The identity of the sender</param>
	/// <param name="magTag">The key confirmation string</param>
	public OwlKeyConfirmation(string id, BigInteger magTag) {
		this.id = id;
		this.macTag = magTag;
	}

	/// <summary>Get the identity of the sender</summary>
	/// <value>The identity of the sender</value>
	public virtual string Id {
		get {
			return id;
		}
	}

	/// <summary>Get the MAC tag which serves as a key confirmation string</summary>
	/// <value>The MAC tag</value>
	public virtual BigInteger MacTag {
		get {
			return macTag;
		}
	}
}
