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

/*
 * A server in the Owl key exchange protocol specifically for the user registration phase.
 * <p>
 * See {@link OwlClientRegistration} for more details on the user registration in Owl.
 * <p>
 * This class is stateful and NOT threadsafe.
 * Each instance should only be used for ONE complete Owl registration phase
 * (i.e. a new {@link OwlServerRegistration} and {@link OwlClientRegistration} should be constructed for each new Owl exchange).
 */
public partial class OwlServerRegistration {
	/*
	 * Possible state for user registration.
	 */
	public const bool REGISTRATION_NOT_CALLED = false;

	public const bool REGISTRATION_CALLED = true;

	/*
	 * Unique identifier of this server.
	 * The client and server in the exchange must NOT share the same id.
	 */
	private readonly string serverId;

	/*
	 * Digest to use during calculations.
	 */
	private readonly IDigest digest;

	/*
	 * Source of secure random data.
	 */
	private readonly SecureRandom random;

	private AbstractFpCurve ecCurve;

	private BigInteger h;

	private BigInteger q;

	private BigInteger n;

	private ECPoint g;

	/*
	 * Checks if user registration is called more than once.
	 */
	private bool registrationState;

	/*
	 * Check's the status of the user registration
	 * I.E. whether or not this server has registered a user already.
	 * See the <code>REGSITRATION_*</code> constants for possible values.
	 * @return true if the user has been registered or false otherwise
	 */
	public virtual bool GetRegistrationState() {
		return this.registrationState;
	}

	/*
	 * Convenience constructor for a new {@link OwlServerRegistration} that uses
	 * the {@link OwlCurves#NIST_P256} elliptic curve,
	 * a SHA-256 digest, and a default {@link SecureRandom} implementation.
	 * <p>
	 * After construction, the {@link #getRegistrationState() registrationState} will be  {@link #REGISTRATION_NOT_CALLED}.
	 *
	 * @param serverId unique identifier of this server.
	 *                      The server and client in the exchange must NOT share the same id.
	 * @throws NullPointerException     if any argument is null
	 */
	public OwlServerRegistration(string serverId) : this(serverId, OwlCurves.NIST_P256) {
	}

	/*
	 * Convenience constructor for a new {@link OwlServerRegistration} that uses
	 * a SHA-256 digest and a default {@link SecureRandom} implementation.
	 * <p>
	 * After construction, the {@link #getRegistrationState() registrationState} will be  {@link #REGISTRATION_NOT_CALLED}.
	 *
	 * @param serverId unique identifier of this server.
	 *                      The server and client in the exchange must NOT share the same id.
	 * @param curve         elliptic curve
	 *                      See {@link OwlCurves} for standard curves.
	 * @throws NullPointerException     if any argument is null
	 */
	public OwlServerRegistration(string serverId, OwlCurve curve) : this(serverId, curve, Sha256Digest.NewInstance(), CryptoServicesRegistrar.GetSecureRandom()) {
	}

	/*
	 * Construct a new {@link OwlServerRegistration}.
	 * <p>
	 * After construction, the {@link #getRegistrationState() registrationState} will be  {@link #REGISTRATION_NOT_CALLED}.
	 *
	 * @param serverId unique identifier of this server.
	 *                      The client and server in the exchange must NOT share the same id.
	 * @param curve         elliptic curve; see {@link OwlCurves} for standard curves
	 * @param digest        digest to use during zero knowledge proofs and key confirmation (SHA-256 or stronger preferred)
	 * @param random        source of secure random data for x3 and x4, and for the zero knowledge proofs
	 * @throws NullPointerException     if any argument is null
	 */
	public OwlServerRegistration(string serverId, OwlCurve curve, IDigest digest, SecureRandom random) {
		OwlUtil.ValidateNotNull(serverId, "serverId");
		OwlUtil.ValidateNotNull(curve, "curve params");
		OwlUtil.ValidateNotNull(digest, "digest");
		OwlUtil.ValidateNotNull(random, "random");
		this.serverId = serverId;
		this.ecCurve = curve.GetCurve();
		this.q = curve.GetQ();
		this.h = curve.GetH();
		this.g = curve.GetG();
		this.n = curve.GetN();
		this.digest = digest;
		this.random = random;
		this.registrationState = REGISTRATION_NOT_CALLED;
	}

	/*
	 * Receives the payload sent by the client as part of user registration, and stores necessary values in the server.
	 * <p>
	 * Must be called after {@link OwlClientRegistration#initiateUserRegistration()} by the {@link OwlClient}.
	 * @param userLoginRegistrationReceived {@link OwlInitialRegistration}
	 * @return {@link OwlFinishRegistration}
	 * @throws IllegalStateException if this functions is called more than once.
	 * @throws CryptoException if validation of the payload fails
	 */
	public virtual OwlFinishRegistration RegisterUseronServer(OwlInitialRegistration userLoginRegistrationReceived) {
		if (this.registrationState) {
			throw new System.InvalidOperationException("Server has already registrered this payload, by " + serverId);
		}
		BigInteger x3 = OwlUtil.GenerateX1(n, random);
		ECPoint gx3 = OwlUtil.CalculateGx(g, x3);
		ECSchnorrZkp knowledgeProofForX3 = OwlUtil.CalculateZeroknowledgeProof(g, n, x3, gx3, digest, serverId, random);
		string clientId = userLoginRegistrationReceived.GetClientId();
		BigInteger pi = userLoginRegistrationReceived.GetPi();
		ECPoint gt = userLoginRegistrationReceived.GetGt();
		OwlUtil.ValidateParticipantIdsDiffer(clientId, serverId);
		if (pi.CompareTo(BigInteger.ONE) == -1 || pi.CompareTo(n.Subtract(BigInteger.ONE)) == 1) {
			throw new CryptoException("pi is not in the range of [1, n-1]. for " + serverId);
		}
		OwlUtil.ValidatePublicKey(gt, ecCurve, q, h);
		this.registrationState = REGISTRATION_CALLED;
		return new OwlFinishRegistration(clientId, knowledgeProofForX3, gx3, pi, gt);
	}
}
