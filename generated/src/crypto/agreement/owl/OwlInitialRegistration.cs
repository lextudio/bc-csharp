namespace Org.BouncyCastle.Crypto.Agreement.Owl;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>
/// The payload sent by <see cref="OwlClientRegistration"/>, during the user registration phase of an Owl exchange.
/// </summary>
/// <remarks>
/// <para>
/// The <see cref="OwlClientRegistration"/> creates and sends an instance
/// of this payload to the <see cref="OwlServerRegistration"/>.
/// The payload to send should be created via
/// <see cref="OwlClientRegistration.InitiateUserRegistration"/>.
/// </para><para>
/// Each <see cref="OwlServerRegistration"/> must also validate the payload
/// received from the <see cref="OwlClientRegistration"/>.
/// The received payload should be validated via
/// <see cref="OwlServerRegistration.RegisterUseronServer"/>.</para>
/// </remarks>
public partial class OwlInitialRegistration {
	/// <summary>Unique identifier for the client (same as username).</summary>
	/// <remarks>Must not be the same as the unique identifier for the server.</remarks>
	private readonly string clientId;

	/// <summary>The value of pi = H(t), where t = H(Username||password) mod n</summary>
	private readonly BigInteger pi;

	/// <summary>The value of T = t * [G]</summary>
	private readonly ECPoint gt;

	/// <summary>Constructor of OwlInitialRegistration</summary>
	/// <param name="clientId">Client identity (or username)</param>
	/// <param name="pi">pi = H(t), where t = H(Username||password) mod(n)</param>
	/// <param name="gt">T = t * [G]</param>
	public OwlInitialRegistration(string clientId, BigInteger pi, ECPoint gt) {
		OwlUtil.ValidateNotNull(clientId, "clientId");
		OwlUtil.ValidateNotNull(pi, "pi");
		OwlUtil.ValidateNotNull(gt, "gt");
		this.clientId = clientId;
		this.pi = pi;
		this.gt = gt;
	}

	/// <summary>Get the client identity (or username)</summary>
	/// <value>The client identity</value>
	public virtual string ClientId {
		get {
			return clientId;
		}
	}

	/// <summary>Get pi = H(t), where t = H(Username||password) mod(n)</summary>
	/// <value>pi</value>
	public virtual BigInteger Pi {
		get {
			return pi;
		}
	}

	/// <summary>Get T = t * [G]</summary>
	/// <value>T</value>
	public virtual ECPoint Gt {
		get {
			return gt;
		}
	}
}
