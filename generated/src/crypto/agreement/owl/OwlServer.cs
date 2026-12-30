namespace Org.BouncyCastle.Crypto.Agreement.Owl;

using Org.BouncyCastle.Sharpen;
using AbstractFpCurve = Org.BouncyCastle.Math.EC.AbstractFpCurve;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;

/*
 * A server in the Elliptic Curve Owl key exchange protocol.
 * <p>
 * See {@link OwlClient} for more details about Owl.
 */
public partial class OwlServer {
	/*
	 * Possible internal states.  Used for state checking.
	 */
	public const int STATE_INITIALISED = 0;

	public const int STATE_LOGIN_INITIALISED = 10;

	public const int STATE_LOGIN_FINISHED = 20;

	public const int STATE_KEY_CALCULATED = 30;

	public const int STATE_KC_INITIALISED = 40;

	public const int STATE_KC_VALIDATED = 50;

	/*
	 * Unique identifier of this server.
	 * The client and server in the exchange must NOT share the same id.
	 */
	private readonly string serverId;

	/*
	 * Unique identifier for the client in the exchange.
	 */
	private string clientId;

	/*
	 * Digest to use during calculations.
	 */
	private readonly IDigest digest;

	/*
	 * Source of secure random data.
	 */
	private readonly SecureRandom random;

	private AbstractFpCurve ecCurve;

	private BigInteger q;

	private BigInteger h;

	private BigInteger n;

	private ECPoint g;

	/*
	 * Server's x4.
	 */
	private BigInteger x4;

	/*
	 * Client's gx1.
	 */
	private ECPoint gx1;

	/*
	 * Client's gx2.
	 */
	private ECPoint gx2;

	/*
	 * Server's gx3.
	 */
	private ECPoint gx3;

	/*
	 * Server's gx4.
	 */
	private ECPoint gx4;

	/*
	 * Shared secret used for authentication pi = H(t) mod n
	 */
	private BigInteger pi;

	/*
	 * Client's T, Password verifier stored on server
	 */
	private ECPoint gt;

	/*
	 * Server's beta value used in login authentication
	 */
	private ECPoint beta;

	/*
	 * ECSchnorrZKP knowledge proof for x1, using {@link ECSchnorrZKP}
	 */
	private ECSchnorrZkp knowledgeProofForX1;

	/*
	 * ECSchnorrZKP knowledge proof for x2, using {@link ECSchnorrZKP}
	 */
	private ECSchnorrZkp knowledgeProofForX2;

	/*
	 * ECSchnorrZKP knowledge proof for x3, using {@link ECSchnorrZKP}
	 */
	private ECSchnorrZkp knowledgeProofForX3;

	/*
	 * ECSchnorrZKP knowledge proof for x4, using {@link ECSchnorrZKP}
	 */
	private ECSchnorrZkp knowledgeProofForX4;

	/*
	 * ECSchnorrZKP knowledge proof for beta, using {@link ECSchnorrZKP}
	 */
	private ECSchnorrZkp knowledgeProofForBeta;

	/*
	 *  The raw key K used to calculate a session key.
	 */
	private ECPoint rawKey;

	/*
	 * The current state.
	 * See the {@code STATE_*} constants for possible values.
	 */
	private int state;

	/*
	 * Convenience constructor for a new {@link OwlServer} that uses
	 * the {@link OwlCurves#NIST_P256} elliptic curve,
	 * a SHA-256 digest, and a default {@link SecureRandom} implementation.
	 * <p>
	 * After construction, the {@link #getState() state} will be {@link #STATE_INITIALISED}.
	 *
	 * @param serverId unique identifier of this server.
	 *                      The server and client in the exchange must NOT share the same id.
	 * @throws NullPointerException     if any argument is null
	 */
	public OwlServer(string serverId) : this(serverId, OwlCurves.NIST_P256) {
	}

	/*
	 * Convenience constructor for a new {@link OwlServer} that uses
	 * a SHA-256 digest and a default {@link SecureRandom} implementation.
	 * <p>
	 * After construction, the {@link #getState() state} will be {@link #STATE_INITIALISED}.
	 *
	 * @param serverId unique identifier of this server.
	 *                      The server and client in the exchange must NOT share the same id.
	 * @param curve         elliptic curve
	 *                      See {@link OwlCurves} for standard curves.
	 * @throws NullPointerException     if any argument is null
	 */
	public OwlServer(string serverId, OwlCurve curve) : this(serverId, curve, Sha256Digest.NewInstance(), CryptoServicesRegistrar.GetSecureRandom()) {
	}

	/*
	 * Construct a new {@link OwlServer}.
	 * <p>
	 * After construction, the {@link #getState() state} will be {@link #STATE_INITIALISED}.
	 *
	 * @param serverId unique identifier of this server.
	 *                      The client and server in the exchange must NOT share the same id.
	 * @param curve         elliptic curve
	 *                      See {@link OwlCurves} for standard curves
	 * @param digest        digest to use during zero knowledge proofs and key confirmation (SHA-256 or stronger preferred)
	 * @param random        source of secure random data for x3 and x4, and for the zero knowledge proofs
	 * @throws NullPointerException     if any argument is null
	 */
	public OwlServer(string serverId, OwlCurve curve, IDigest digest, SecureRandom random) {
		OwlUtil.ValidateNotNull(serverId, "serverId");
		OwlUtil.ValidateNotNull(curve, "curve params");
		OwlUtil.ValidateNotNull(digest, "digest");
		OwlUtil.ValidateNotNull(random, "random");
		this.serverId = serverId;
		this.ecCurve = curve.GetCurve();
		this.g = curve.GetG();
		this.h = curve.GetH();
		this.n = curve.GetN();
		this.q = curve.GetQ();
		this.digest = digest;
		this.random = random;
		this.state = STATE_INITIALISED;
	}

	/*
	 * Gets the current state of this server.
	 * See the <code>STATE_*</code> constants for possible values.
	 *
	 * @return The state of the server
	 */
	public virtual int GetState() {
		return this.state;
	}

	/*
	 * Validates the payload sent by {@link OwlClient#authenticationInitiate()} by {@link OwlClient}, and then creates a new {@link OwlAuthenticationServerResponse} payload and sends it to the {@link OwlClient}.
	 * <p>
	 * Must be called prior to {@link #authenticationServerEnd(OwlAuthenticationFinish)}.
	 * <p>
	 * After execution, the {@link #getState() state} will be {@link #STATE_LOGIN_INITIALISED}.
	 *
	 * @param authenticationInitiate    payload sent by {@link OwlClient#authenticationInitiate()} to be validated and used for further calculation.
	 * @param userLoginCredentials      comes from the server where it stored the user login credentials as part of the user login registration.
	 * @return {@link OwlAuthenticationServerResponse}
	 * @throws CryptoException          if validation fails.
	 * @throws IllegalStateException    if called multiple times.
	 */
	public virtual OwlAuthenticationServerResponse AuthenticationServerResponse(OwlAuthenticationInitiate authenticationInitiate, OwlFinishRegistration userLoginCredentials) {
		if (this.state >= STATE_LOGIN_INITIALISED) {
			throw new System.InvalidOperationException("Response to client authentication initiation already created by " + serverId);
		}
		this.clientId = authenticationInitiate.GetClientId();
		this.gx1 = authenticationInitiate.GetGx1();
		this.gx2 = authenticationInitiate.GetGx2();
		this.knowledgeProofForX1 = authenticationInitiate.GetKnowledgeProofForX1();
		this.knowledgeProofForX2 = authenticationInitiate.GetKnowledgeProofForX2();
		OwlUtil.ValidateParticipantIdsDiffer(serverId, authenticationInitiate.GetClientId());
		OwlUtil.ValidateZeroknowledgeProof(g, gx1, knowledgeProofForX1, q, n, ecCurve, h, authenticationInitiate.GetClientId(), digest);
		OwlUtil.ValidateZeroknowledgeProof(g, gx2, knowledgeProofForX2, q, n, ecCurve, h, authenticationInitiate.GetClientId(), digest);
		this.x4 = OwlUtil.GenerateX1(n, random);
		this.gx4 = OwlUtil.CalculateGx(g, x4);
		this.knowledgeProofForX4 = OwlUtil.CalculateZeroknowledgeProof(g, n, x4, gx4, digest, serverId, random);
		this.gx3 = userLoginCredentials.GetGx3();
		this.pi = userLoginCredentials.GetPi();
		this.knowledgeProofForX3 = userLoginCredentials.GetKnowledgeProofForX3();
		this.gt = userLoginCredentials.GetGt();
		OwlUtil.ValidateParticipantIdsEqual(this.clientId, userLoginCredentials.GetClientId());
		ECPoint betaG = OwlUtil.CalculateGA(gx1, gx2, gx3);
		BigInteger x4pi = OwlUtil.CalculateX2s(n, x4, pi);
		this.beta = OwlUtil.CalculateA(betaG, x4pi);
		this.knowledgeProofForBeta = OwlUtil.CalculateZeroknowledgeProof(betaG, n, x4pi, beta, digest, serverId, random);
		this.state = STATE_LOGIN_INITIALISED;
		return new OwlAuthenticationServerResponse(serverId, gx3, gx4, knowledgeProofForX3, knowledgeProofForX4, beta, knowledgeProofForBeta);
	}

	/*
	 * Validates the payload received from the client during the third pass of the Owl protocol.
	 * Must be called prior to {@link #calculateKeyingMaterial()}.
	 * <p>
	 * After execution, the {@link #getState() state} will be {@link #STATE_LOGIN_FINISHED}.
	 *
	 * @param authenticationFinish      payload sent by {@link OwlClient#authenticationFinish(OwlAuthenticationServerResponse)} to be validated.
	 *
	 * @throws CryptoException          if validation fails.
	 * @throws IllegalStateException    if called prior to {@link #authenticationServerResponse(OwlAuthenticationInitiate, OwlFinishRegistration)}, or multiple times
	 */
	public virtual void AuthenticationServerEnd(OwlAuthenticationFinish authenticationFinish) {
		if (this.state >= STATE_LOGIN_FINISHED) {
			throw new System.InvalidOperationException("Server's authentication ending already called by " + serverId);
		}
		if (this.state < STATE_LOGIN_INITIALISED) {
			throw new System.InvalidOperationException("Authentication server response required before authentication finish by " + this.serverId);
		}
		ECPoint alpha = authenticationFinish.GetAlpha();
		ECPoint alphaG = OwlUtil.CalculateGA(gx1, gx3, gx4);
		ECSchnorrZkp knowledgeProofForAlpha = authenticationFinish.GetKnowledgeProofForAlpha();
		OwlUtil.ValidateZeroknowledgeProof(alphaG, alpha, knowledgeProofForAlpha, q, n, ecCurve, h, clientId, digest);
		BigInteger x4pi = OwlUtil.CalculateX2s(n, x4, pi);
		this.rawKey = OwlUtil.CalculateKeyingMaterial(gx2, x4, x4pi, alpha);
		BigInteger hTranscript = OwlUtil.CalculateTranscript(rawKey, clientId, gx1, gx2, knowledgeProofForX1, knowledgeProofForX2, serverId, gx3, gx4, knowledgeProofForX3, knowledgeProofForX4, beta, knowledgeProofForBeta, alpha, knowledgeProofForAlpha, digest);
		OwlUtil.ValidateR(authenticationFinish.GetR(), gx1, hTranscript, gt, g, n);
		OwlUtil.ValidateParticipantIdsDiffer(serverId, authenticationFinish.GetClientId());
		OwlUtil.ValidateParticipantIdsEqual(this.clientId, authenticationFinish.GetClientId());
		this.state = STATE_LOGIN_FINISHED;
	}

	/*
	 * Calculates and returns the key material.
	 * A session key must be derived from this key material using a secure key derivation function (KDF).
	 * The KDF used to derive the key is handled externally (i.e. not by {@link OwlServer}).
	 * <p>
	 * The keying material will be identical for client and server if and only if
	 * the login password is the same as the password stored by the server.  i.e. If the client and
	 * server do not share the same password, then each  will derive a different key.
	 * Rememeber, the server does not explicitly hold the password, but a secret value derived from the password
	 * sent to the server by the client during user registration.
	 * Therefore, if you immediately start using a key derived from
	 * the keying material, then you must handle detection of incorrect keys.
	 * Validation of the r value also detects if passwords are different between user registration and user login.
	 * If you want to check the equality of the key materials derived at the two sides explicitly, you can perform explicit
	 * key confirmation.  See {@link OwlServer} for details on how to execute
	 * key confirmation.
	 * <p>
	 * {@link #authenticationServerEnd(OwlAuthenticationFinish)} must be called prior to this method.
	 * <p>
	 * After execution, the {@link #getState() state} will be  {@link #STATE_KEY_CALCULATED}.
	 *
	 * @return The raw key material produced by the Owl key exchange process
	 * @throws IllegalStateException if called prior to {@link #authenticationServerEnd(OwlAuthenticationFinish)},
	 *                               or if called multiple times.
	 */
	public virtual BigInteger CalculateKeyingMaterial() {
		if (this.state >= STATE_KEY_CALCULATED) {
			throw new System.InvalidOperationException("Key already calculated for " + serverId);
		}
		if (this.state < STATE_LOGIN_FINISHED) {
			throw new System.InvalidOperationException("Server must validate client's final payload prior to creating key for " + serverId);
		}
		BigInteger keyingMaterial = rawKey.Normalize().AffineXCoord.ToBigInteger();
		/*
		 * Clear the ephemeral private key fields as well.
		 * Note that we're relying on the garbage collector to do its job to clean these up.
		 * The old objects will hang around in memory until the garbage collector destroys them.
		 *
		 * If the ephemeral private key x4 are leaked,
		 * the attacker might be able to brute-force the password.
		 */
		this.x4 = null;
		this.beta = null;
		this.gt = null;
		this.rawKey = null;
		/*
		 * Do not clear gx* yet, since those are needed by key confirmation.
		 */
		this.state = STATE_KEY_CALCULATED;
		return keyingMaterial;
	}

	/*
	 * Creates and returns the payload to send to the client as part of Key Confirmation.
	 * <p>
	 * See {@link OwlClient} for more details on Key Confirmation.
	 * <p>
	 * After execution, the {@link #getState() state} will be  {@link #STATE_KC_INITIALISED}.
	 *
	 * @param keyingMaterial The keying material as returned from {@link #calculateKeyingMaterial()}.
	 * @return {@link OwlKeyConfirmation}
	 * @throws IllegalStateException if called prior to {@link #calculateKeyingMaterial()}, or multiple times
	 */
	public virtual OwlKeyConfirmation InitiateKeyConfirmation(BigInteger keyingMaterial) {
		if (this.state >= STATE_KC_INITIALISED) {
			throw new System.InvalidOperationException("Key confirmation payload already created for " + this.serverId);
		}
		if (this.state < STATE_KEY_CALCULATED) {
			throw new System.InvalidOperationException("Keying material must be calculated prior to creating key confirmation payload for " + this.serverId);
		}
		BigInteger macTag = OwlUtil.CalculateMacTag(this.serverId, this.clientId, this.gx3, this.gx4, this.gx1, this.gx2, keyingMaterial, this.digest);
		this.state = STATE_KC_INITIALISED;
		return new OwlKeyConfirmation(serverId, macTag);
	}

	/*
	 * Validates the payload received from the client as part of Key Confirmation.
	 * <p>
	 * See {@link OwlClient} for more details on Key Confirmation.
	 * <p>
	 * After execution, the {@link #getState() state} will be {@link #STATE_KC_VALIDATED}.
	 *
	 * @param keyConfirmationPayload The key confirmation payload received from the client..
	 * @param keyingMaterial        The keying material as returned from {@link #calculateKeyingMaterial()}.
	 * @throws CryptoException       if validation fails.
	 * @throws IllegalStateException if called prior to {@link #calculateKeyingMaterial()}, or multiple times
	 */
	public virtual void ValidateKeyConfirmation(OwlKeyConfirmation keyConfirmationPayload, BigInteger keyingMaterial) {
		if (this.state >= STATE_KC_VALIDATED) {
			throw new System.InvalidOperationException("Validation already attempted for key confirmation payload by " + serverId);
		}
		if (this.state < STATE_KEY_CALCULATED) {
			throw new System.InvalidOperationException("Keying material must be calculated validated prior to validating key confirmation payload for " + this.serverId);
		}
		OwlUtil.ValidateParticipantIdsDiffer(serverId, keyConfirmationPayload.GetId());
		OwlUtil.ValidateParticipantIdsEqual(this.clientId, keyConfirmationPayload.GetId());
		OwlUtil.ValidateMacTag(this.serverId, this.clientId, this.gx3, this.gx4, this.gx1, this.gx2, keyingMaterial, this.digest, keyConfirmationPayload.GetMacTag());
		/*
		 * Clear the rest of the fields.
		 */
		this.gx1 = null;
		this.gx2 = null;
		this.gx3 = null;
		this.gx4 = null;
		this.state = STATE_KC_VALIDATED;
	}
}
