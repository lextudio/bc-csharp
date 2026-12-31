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

/// <summary>A server in the Elliptic Curve Owl key exchange protocol.</summary>
/// <remarks>See <see cref="OwlClient"/> for more details about Owl.</remarks>
public partial class OwlServer {
	/*
	 * Possible internal states.  Used for state checking.
	 */
	public const int StateInitialised = 0;

	public const int StateLoginInitialised = 10;

	public const int StateLoginFinished = 20;

	public const int StateKeyCalculated = 30;

	public const int StateKcInitialised = 40;

	public const int StateKcValidated = 50;

	/// <summary>
	/// Unique identifier of this server.
	/// The client and server in the exchange must NOT share the same id.
	/// </summary>
	private readonly string serverId;

	/// <summary>Unique identifier for the client in the exchange.</summary>
	private string clientId;

	/// <summary>Digest to use during calculations.</summary>
	private readonly IDigest digest;

	/// <summary>Source of secure random data.</summary>
	private readonly SecureRandom random;

	private AbstractFpCurve ecCurve;

	private BigInteger q;

	private BigInteger h;

	private BigInteger n;

	private ECPoint g;

	/// <summary>Server's x4.</summary>
	private BigInteger x4;

	/// <summary>Client's gx1.</summary>
	private ECPoint gx1;

	/// <summary>Client's gx2.</summary>
	private ECPoint gx2;

	/// <summary>Server's gx3.</summary>
	private ECPoint gx3;

	/// <summary>Server's gx4.</summary>
	private ECPoint gx4;

	/// <summary>Shared secret used for authentication pi = H(t) mod n</summary>
	private BigInteger pi;

	/// <summary>Client's T, Password verifier stored on server</summary>
	private ECPoint gt;

	/// <summary>Server's beta value used in login authentication</summary>
	private ECPoint beta;

	/// <summary>ECSchnorrZKP knowledge proof for x1, using <see cref="ECSchnorrZkp"/></summary>
	private ECSchnorrZkp knowledgeProofForX1;

	/// <summary>ECSchnorrZKP knowledge proof for x2, using <see cref="ECSchnorrZkp"/></summary>
	private ECSchnorrZkp knowledgeProofForX2;

	/// <summary>ECSchnorrZKP knowledge proof for x3, using <see cref="ECSchnorrZkp"/></summary>
	private ECSchnorrZkp knowledgeProofForX3;

	/// <summary>ECSchnorrZKP knowledge proof for x4, using <see cref="ECSchnorrZkp"/></summary>
	private ECSchnorrZkp knowledgeProofForX4;

	/// <summary>ECSchnorrZKP knowledge proof for beta, using <see cref="ECSchnorrZkp"/></summary>
	private ECSchnorrZkp knowledgeProofForBeta;

	/// <summary>The raw key K used to calculate a session key.</summary>
	private ECPoint rawKey;

	/// <summary>
	/// The current state.
	/// See the <c>STATE_*</c> constants for possible values.
	/// </summary>
	private int state;

	/// <summary>
	/// Convenience constructor for a new <see cref="OwlServer"/> that uses
	/// the <see cref="OwlCurves.NistP256"/> elliptic curve,
	/// a SHA-256 digest, and a default <c>SecureRandom</c> implementation.
	/// </summary>
	/// <param name="serverId">
	/// unique identifier of this server.
	///                      The server and client in the exchange must NOT share the same id.
	/// </param>
	/// <remarks>
	/// <para>
	/// After construction, the <see cref="OwlServer.State">state</see> will be <see cref="OwlServer.StateInitialised"/>.</para><para>Throws <c>NullPointerException</c> if any argument is null</para>
	/// </remarks>
	public OwlServer(string serverId) : this(serverId, OwlCurves.NistP256) {
	}

	/// <summary>
	/// Convenience constructor for a new <see cref="OwlServer"/> that uses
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
	/// After construction, the <see cref="OwlServer.State">state</see> will be <see cref="OwlServer.StateInitialised"/>.</para><para>Throws <c>NullPointerException</c> if any argument is null</para>
	/// </remarks>
	public OwlServer(string serverId, OwlCurve curve) : this(serverId, curve, Sha256Digest.NewInstance(), CryptoServicesRegistrar.SecureRandom) {
	}

	/// <summary>Construct a new <see cref="OwlServer"/>.</summary>
	/// <param name="serverId">
	/// unique identifier of this server.
	///                      The client and server in the exchange must NOT share the same id.
	/// </param>
	/// <param name="curve">
	/// elliptic curve
	///                      See <see cref="OwlCurves"/> for standard curves
	/// </param>
	/// <param name="digest">
	/// digest to use during zero knowledge proofs and key confirmation (SHA-256 or stronger preferred)
	/// </param>
	/// <param name="random">source of secure random data for x3 and x4, and for the zero knowledge proofs</param>
	/// <remarks>
	/// <para>
	/// After construction, the <see cref="OwlServer.State">state</see> will be <see cref="OwlServer.StateInitialised"/>.</para><para>Throws <c>NullPointerException</c> if any argument is null</para>
	/// </remarks>
	public OwlServer(string serverId, OwlCurve curve, IDigest digest, SecureRandom random) {
		OwlUtil.ValidateNotNull(serverId, "serverId");
		OwlUtil.ValidateNotNull(curve, "curve params");
		OwlUtil.ValidateNotNull(digest, "digest");
		OwlUtil.ValidateNotNull(random, "random");
		this.serverId = serverId;
		this.ecCurve = curve.Curve;
		this.g = curve.G;
		this.h = curve.H;
		this.n = curve.N;
		this.q = curve.Q;
		this.digest = digest;
		this.random = random;
		this.state = StateInitialised;
	}

	/// <summary>
	/// Gets the current state of this server.
	/// See the <c>STATE_*</c> constants for possible values.
	/// </summary>
	/// <value>The state of the server</value>
	public virtual int State {
		get {
			return this.state;
		}
	}

	/// <summary>
	/// Validates the payload sent by <see cref="OwlClient.AuthenticationInitiate"/> by <see cref="OwlClient"/>, and then creates a new <see cref="OwlAuthenticationServerResponse"/> payload and sends it to the <see cref="OwlClient"/>.
	/// </summary>
	/// <param name="authenticationInitiate">
	/// payload sent by <see cref="OwlClient.AuthenticationInitiate"/> to be validated and used for further calculation.
	/// </param>
	/// <param name="userLoginCredentials">
	/// comes from the server where it stored the user login credentials as part of the user login registration.
	/// </param>
	/// <returns><see cref="OwlAuthenticationServerResponse"/></returns>
	/// <exception cref="CryptoException">if validation fails.</exception>
	/// <remarks>
	/// <para>
	/// Must be called prior to <see cref="OwlServer.AuthenticationServerEnd"/>.
	/// </para><para>
	/// After execution, the <see cref="OwlServer.State">state</see> will be <see cref="OwlServer.StateLoginInitialised"/>.</para><para>Throws <c>IllegalStateException</c> if called multiple times.</para>
	/// </remarks>
	public virtual OwlAuthenticationServerResponse AuthenticationServerResponse(OwlAuthenticationInitiate authenticationInitiate, OwlFinishRegistration userLoginCredentials) {
		if (this.state >= StateLoginInitialised) {
			throw new System.InvalidOperationException("Response to client authentication initiation already created by " + serverId);
		}
		this.clientId = authenticationInitiate.ClientId;
		this.gx1 = authenticationInitiate.Gx1;
		this.gx2 = authenticationInitiate.Gx2;
		this.knowledgeProofForX1 = authenticationInitiate.KnowledgeProofForX1;
		this.knowledgeProofForX2 = authenticationInitiate.KnowledgeProofForX2;
		OwlUtil.ValidateParticipantIdsDiffer(serverId, authenticationInitiate.ClientId);
		OwlUtil.ValidateZeroknowledgeProof(g, gx1, knowledgeProofForX1, q, n, ecCurve, h, authenticationInitiate.ClientId, digest);
		OwlUtil.ValidateZeroknowledgeProof(g, gx2, knowledgeProofForX2, q, n, ecCurve, h, authenticationInitiate.ClientId, digest);
		this.x4 = OwlUtil.GenerateX1(n, random);
		this.gx4 = OwlUtil.CalculateGx(g, x4);
		this.knowledgeProofForX4 = OwlUtil.CalculateZeroknowledgeProof(g, n, x4, gx4, digest, serverId, random);
		this.gx3 = userLoginCredentials.Gx3;
		this.pi = userLoginCredentials.Pi;
		this.knowledgeProofForX3 = userLoginCredentials.KnowledgeProofForX3;
		this.gt = userLoginCredentials.Gt;
		OwlUtil.ValidateParticipantIdsEqual(this.clientId, userLoginCredentials.ClientId);
		ECPoint betaG = OwlUtil.CalculateGA(gx1, gx2, gx3);
		BigInteger x4pi = OwlUtil.CalculateX2s(n, x4, pi);
		this.beta = OwlUtil.CalculateA(betaG, x4pi);
		this.knowledgeProofForBeta = OwlUtil.CalculateZeroknowledgeProof(betaG, n, x4pi, beta, digest, serverId, random);
		this.state = StateLoginInitialised;
		return new OwlAuthenticationServerResponse(serverId, gx3, gx4, knowledgeProofForX3, knowledgeProofForX4, beta, knowledgeProofForBeta);
	}

	/// <summary>
	/// Validates the payload received from the client during the third pass of the Owl protocol.
	/// Must be called prior to <see cref="OwlServer.CalculateKeyingMaterial"/>.
	/// </summary>
	/// <param name="authenticationFinish">payload sent by <see cref="OwlClient.AuthenticationFinish"/> to be validated.</param>
	/// <exception cref="CryptoException">if validation fails.</exception>
	/// <remarks>
	/// <para>
	/// After execution, the <see cref="OwlServer.State">state</see> will be <see cref="OwlServer.StateLoginFinished"/>.</para><para>Throws <c>IllegalStateException</c> if called prior to <see cref="OwlServer.AuthenticationServerResponse"/>, or multiple times</para>
	/// </remarks>
	public virtual void AuthenticationServerEnd(OwlAuthenticationFinish authenticationFinish) {
		if (this.state >= StateLoginFinished) {
			throw new System.InvalidOperationException("Server's authentication ending already called by " + serverId);
		}
		if (this.state < StateLoginInitialised) {
			throw new System.InvalidOperationException("Authentication server response required before authentication finish by " + this.serverId);
		}
		ECPoint alpha = authenticationFinish.Alpha;
		ECPoint alphaG = OwlUtil.CalculateGA(gx1, gx3, gx4);
		ECSchnorrZkp knowledgeProofForAlpha = authenticationFinish.KnowledgeProofForAlpha;
		OwlUtil.ValidateZeroknowledgeProof(alphaG, alpha, knowledgeProofForAlpha, q, n, ecCurve, h, clientId, digest);
		BigInteger x4pi = OwlUtil.CalculateX2s(n, x4, pi);
		this.rawKey = OwlUtil.CalculateKeyingMaterial(gx2, x4, x4pi, alpha);
		BigInteger hTranscript = OwlUtil.CalculateTranscript(rawKey, clientId, gx1, gx2, knowledgeProofForX1, knowledgeProofForX2, serverId, gx3, gx4, knowledgeProofForX3, knowledgeProofForX4, beta, knowledgeProofForBeta, alpha, knowledgeProofForAlpha, digest);
		OwlUtil.ValidateR(authenticationFinish.R, gx1, hTranscript, gt, g, n);
		OwlUtil.ValidateParticipantIdsDiffer(serverId, authenticationFinish.ClientId);
		OwlUtil.ValidateParticipantIdsEqual(this.clientId, authenticationFinish.ClientId);
		this.state = StateLoginFinished;
	}

	/// <summary>
	/// Calculates and returns the key material.
	/// A session key must be derived from this key material using a secure key derivation function (KDF).
	/// The KDF used to derive the key is handled externally (i.e. not by <see cref="OwlServer"/>).
	/// </summary>
	/// <returns>The raw key material produced by the Owl key exchange process</returns>
	/// <remarks>
	/// <para>
	/// The keying material will be identical for client and server if and only if
	/// the login password is the same as the password stored by the server.  i.e. If the client and
	/// server do not share the same password, then each  will derive a different key.
	/// Rememeber, the server does not explicitly hold the password, but a secret value derived from the password
	/// sent to the server by the client during user registration.
	/// Therefore, if you immediately start using a key derived from
	/// the keying material, then you must handle detection of incorrect keys.
	/// Validation of the r value also detects if passwords are different between user registration and user login.
	/// If you want to check the equality of the key materials derived at the two sides explicitly, you can perform explicit
	/// key confirmation.  See <see cref="OwlServer"/> for details on how to execute
	/// key confirmation.
	/// </para><para>
	/// <see cref="OwlServer.AuthenticationServerEnd"/> must be called prior to this method.
	/// </para><para>
	/// After execution, the <see cref="OwlServer.State">state</see> will be  <see cref="OwlServer.StateKeyCalculated"/>.</para><para>Throws <c>IllegalStateException</c> if called prior to <see cref="OwlServer.AuthenticationServerEnd"/>,
	///                               or if called multiple times.</para>
	/// </remarks>
	public virtual BigInteger CalculateKeyingMaterial() {
		if (this.state >= StateKeyCalculated) {
			throw new System.InvalidOperationException("Key already calculated for " + serverId);
		}
		if (this.state < StateLoginFinished) {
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
		this.state = StateKeyCalculated;
		return keyingMaterial;
	}

	/// <summary>Creates and returns the payload to send to the client as part of Key Confirmation.</summary>
	/// <param name="keyingMaterial">The keying material as returned from <see cref="OwlServer.CalculateKeyingMaterial"/>.</param>
	/// <returns><see cref="OwlKeyConfirmation"/></returns>
	/// <remarks>
	/// <para>
	/// See <see cref="OwlClient"/> for more details on Key Confirmation.
	/// </para><para>
	/// After execution, the <see cref="OwlServer.State">state</see> will be  <see cref="OwlServer.StateKcInitialised"/>.</para><para>Throws <c>IllegalStateException</c> if called prior to <see cref="OwlServer.CalculateKeyingMaterial"/>, or multiple times</para>
	/// </remarks>
	public virtual OwlKeyConfirmation InitiateKeyConfirmation(BigInteger keyingMaterial) {
		if (this.state >= StateKcInitialised) {
			throw new System.InvalidOperationException("Key confirmation payload already created for " + this.serverId);
		}
		if (this.state < StateKeyCalculated) {
			throw new System.InvalidOperationException("Keying material must be calculated prior to creating key confirmation payload for " + this.serverId);
		}
		BigInteger macTag = OwlUtil.CalculateMacTag(this.serverId, this.clientId, this.gx3, this.gx4, this.gx1, this.gx2, keyingMaterial, this.digest);
		this.state = StateKcInitialised;
		return new OwlKeyConfirmation(serverId, macTag);
	}

	/// <summary>Validates the payload received from the client as part of Key Confirmation.</summary>
	/// <param name="keyConfirmationPayload">The key confirmation payload received from the client..</param>
	/// <param name="keyingMaterial">The keying material as returned from <see cref="OwlServer.CalculateKeyingMaterial"/>.</param>
	/// <exception cref="CryptoException">if validation fails.</exception>
	/// <remarks>
	/// <para>
	/// See <see cref="OwlClient"/> for more details on Key Confirmation.
	/// </para><para>
	/// After execution, the <see cref="OwlServer.State">state</see> will be <see cref="OwlServer.StateKcValidated"/>.</para><para>Throws <c>IllegalStateException</c> if called prior to <see cref="OwlServer.CalculateKeyingMaterial"/>, or multiple times</para>
	/// </remarks>
	public virtual void ValidateKeyConfirmation(OwlKeyConfirmation keyConfirmationPayload, BigInteger keyingMaterial) {
		if (this.state >= StateKcValidated) {
			throw new System.InvalidOperationException("Validation already attempted for key confirmation payload by " + serverId);
		}
		if (this.state < StateKeyCalculated) {
			throw new System.InvalidOperationException("Keying material must be calculated validated prior to validating key confirmation payload for " + this.serverId);
		}
		OwlUtil.ValidateParticipantIdsDiffer(serverId, keyConfirmationPayload.Id);
		OwlUtil.ValidateParticipantIdsEqual(this.clientId, keyConfirmationPayload.Id);
		OwlUtil.ValidateMacTag(this.serverId, this.clientId, this.gx3, this.gx4, this.gx1, this.gx2, keyingMaterial, this.digest, keyConfirmationPayload.MacTag);
		/*
		 * Clear the rest of the fields.
		 */
		this.gx1 = null;
		this.gx2 = null;
		this.gx3 = null;
		this.gx4 = null;
		this.state = StateKcValidated;
	}
}
