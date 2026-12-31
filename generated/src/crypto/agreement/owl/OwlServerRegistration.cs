namespace Org.BouncyCastle.Crypto.Agreement.Owl;

using Org.BouncyCastle.Sharpen;
using AbstractFpCurve = Org.BouncyCastle.Math.EC.AbstractFpCurve;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;

/// <summary>A server in the Owl key exchange protocol specifically for the user registration phase.</summary>
/// <remarks>
/// <para>
/// See <see cref="OwlClientRegistration"/> for more details on the user registration in Owl.
/// </para><para>
/// This class is stateful and NOT threadsafe.
/// Each instance should only be used for ONE complete Owl registration phase
/// (i.e. a new <see cref="OwlServerRegistration"/> and <see cref="OwlClientRegistration"/> should be constructed for each new Owl exchange).</para>
/// </remarks>
public partial class OwlServerRegistration {
	/*
	 * Possible state for user registration.
	 */
	public const bool RegistrationNotCalled = false;

	public const bool RegistrationCalled = true;

	/// <summary>
	/// Unique identifier of this server.
	/// The client and server in the exchange must NOT share the same id.
	/// </summary>
	private readonly string serverId;

	/// <summary>Digest to use during calculations.</summary>
	private readonly IDigest digest;

	/// <summary>Source of secure random data.</summary>
	private readonly SecureRandom random;

	private AbstractFpCurve ecCurve;

	private BigInteger h;

	private BigInteger q;

	private BigInteger n;

	private ECPoint g;

	/// <summary>Checks if user registration is called more than once.</summary>
	private bool registrationState;

	/// <summary>
	/// Check's the status of the user registration
	/// I.E. whether or not this server has registered a user already.
	/// See the <c>REGSITRATION_*</c> constants for possible values.
	/// </summary>
	/// <value>true if the user has been registered or false otherwise</value>
	public virtual bool RegistrationState {
		get {
			return this.registrationState;
		}
	}

	/// <summary>
	/// Convenience constructor for a new <see cref="OwlServerRegistration"/> that uses
	/// the <see cref="OwlCurves.NistP256"/> elliptic curve,
	/// a SHA-256 digest, and a default <c>SecureRandom</c> implementation.
	/// </summary>
	/// <param name="serverId">
	/// unique identifier of this server.
	///                      The server and client in the exchange must NOT share the same id.
	/// </param>
	/// <remarks>
	/// <para>
	/// After construction, the <see cref="OwlServerRegistration.RegistrationState">registrationState</see> will be  <see cref="OwlServerRegistration.RegistrationNotCalled"/>.</para><para>Throws <c>NullPointerException</c> if any argument is null</para>
	/// </remarks>
	public OwlServerRegistration(string serverId) : this(serverId, OwlCurves.NistP256) {
	}

	/// <summary>
	/// Convenience constructor for a new <see cref="OwlServerRegistration"/> that uses
	/// a SHA-256 digest and a default <c>SecureRandom</c> implementation.
	/// </summary>
	/// <param name="serverId">
	/// unique identifier of this server.
	///                      The server and client in the exchange must NOT share the same id.
	/// </param>
	/// <param name="curve">
	/// elliptic curve
	///                      See <see cref="OwlCurves"/> for standard curves.
	/// </param>
	/// <remarks>
	/// <para>
	/// After construction, the <see cref="OwlServerRegistration.RegistrationState">registrationState</see> will be  <see cref="OwlServerRegistration.RegistrationNotCalled"/>.</para><para>Throws <c>NullPointerException</c> if any argument is null</para>
	/// </remarks>
	public OwlServerRegistration(string serverId, OwlCurve curve) : this(serverId, curve, Sha256Digest.NewInstance(), CryptoServicesRegistrar.SecureRandom) {
	}

	/// <summary>Construct a new <see cref="OwlServerRegistration"/>.</summary>
	/// <param name="serverId">
	/// unique identifier of this server.
	///                      The client and server in the exchange must NOT share the same id.
	/// </param>
	/// <param name="curve">elliptic curve; see <see cref="OwlCurves"/> for standard curves</param>
	/// <param name="digest">
	/// digest to use during zero knowledge proofs and key confirmation (SHA-256 or stronger preferred)
	/// </param>
	/// <param name="random">source of secure random data for x3 and x4, and for the zero knowledge proofs</param>
	/// <remarks>
	/// <para>
	/// After construction, the <see cref="OwlServerRegistration.RegistrationState">registrationState</see> will be  <see cref="OwlServerRegistration.RegistrationNotCalled"/>.</para><para>Throws <c>NullPointerException</c> if any argument is null</para>
	/// </remarks>
	public OwlServerRegistration(string serverId, OwlCurve curve, IDigest digest, SecureRandom random) {
		OwlUtil.ValidateNotNull(serverId, "serverId");
		OwlUtil.ValidateNotNull(curve, "curve params");
		OwlUtil.ValidateNotNull(digest, "digest");
		OwlUtil.ValidateNotNull(random, "random");
		this.serverId = serverId;
		this.ecCurve = curve.Curve;
		this.q = curve.Q;
		this.h = curve.H;
		this.g = curve.G;
		this.n = curve.N;
		this.digest = digest;
		this.random = random;
		this.registrationState = RegistrationNotCalled;
	}

	/// <summary>
	/// Receives the payload sent by the client as part of user registration, and stores necessary values in the server.
	/// </summary>
	/// <param name="userLoginRegistrationReceived"><see cref="OwlInitialRegistration"/></param>
	/// <returns><see cref="OwlFinishRegistration"/></returns>
	/// <exception cref="CryptoException">if validation of the payload fails</exception>
	/// <remarks>
	/// <para>
	/// Must be called after <see cref="OwlClientRegistration.InitiateUserRegistration"/> by the <see cref="OwlClient"/>.</para><para>Throws <c>IllegalStateException</c> if this functions is called more than once.</para>
	/// </remarks>
	public virtual OwlFinishRegistration RegisterUseronServer(OwlInitialRegistration userLoginRegistrationReceived) {
		if (this.registrationState) {
			throw new System.InvalidOperationException("Server has already registrered this payload, by " + serverId);
		}
		BigInteger x3 = OwlUtil.GenerateX1(n, random);
		ECPoint gx3 = OwlUtil.CalculateGx(g, x3);
		ECSchnorrZkp knowledgeProofForX3 = OwlUtil.CalculateZeroknowledgeProof(g, n, x3, gx3, digest, serverId, random);
		string clientId = userLoginRegistrationReceived.ClientId;
		BigInteger pi = userLoginRegistrationReceived.Pi;
		ECPoint gt = userLoginRegistrationReceived.Gt;
		OwlUtil.ValidateParticipantIdsDiffer(clientId, serverId);
		if (pi.CompareTo(BigInteger.ONE) == -1 || pi.CompareTo(n.Subtract(BigInteger.ONE)) == 1) {
			throw new CryptoException("pi is not in the range of [1, n-1]. for " + serverId);
		}
		OwlUtil.ValidatePublicKey(gt, ecCurve, q, h);
		this.registrationState = RegistrationCalled;
		return new OwlFinishRegistration(clientId, knowledgeProofForX3, gx3, pi, gt);
	}
}
