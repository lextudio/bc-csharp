namespace Org.BouncyCastle.Crypto.Agreement.Ecjpake;

using Org.BouncyCastle.Sharpen;
using AbstractFpCurve = Org.BouncyCastle.Math.EC.AbstractFpCurve;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;

/// <summary>A participant in a Password Authenticated Key Exchange by Juggling (J-PAKE) exchange.</summary>
/// <remarks>
/// <para>
/// The J-PAKE exchange is defined by Feng Hao and Peter Ryan in the paper
/// <see href="https://eprint.iacr.org/2010/190.pdf">
/// "J-PAKE: Authenticated Key Exchange Without PKI."</see>
/// </para><para>
/// The J-PAKE protocol is symmetric.
/// There is no notion of a client or server, but rather just two participants.
/// An instance of <see cref="EcjpakeParticipant"/> represents one participant, and
/// is the primary interface for executing the exchange.
/// </para><para>
/// To execute an exchange, construct a <see cref="EcjpakeParticipant"/> on each end,
/// and call the following 7 methods
/// (once and only once, in the given order, for each participant, sending messages between them as described):
/// </para><list type="number">
/// <item><description><see cref="EcjpakeParticipant.CreateRound1PayloadToSend"/> - and send the payload to the other participant</description></item>
/// <item><description><see cref="EcjpakeParticipant.ValidateRound1PayloadReceived"/> - use the payload received from the other participant</description></item>
/// <item><description><see cref="EcjpakeParticipant.CreateRound2PayloadToSend"/> - and send the payload to the other participant</description></item>
/// <item><description><see cref="EcjpakeParticipant.ValidateRound2PayloadReceived"/> - use the payload received from the other participant</description></item>
/// <item><description><see cref="EcjpakeParticipant.CalculateKeyingMaterial"/></description></item>
/// <item><description><see cref="EcjpakeParticipant.CreateRound3PayloadToSend"/> - and send the payload to the other participant</description></item>
/// <item><description><see cref="EcjpakeParticipant.ValidateRound3PayloadReceived"/> - use the payload received from the other participant</description></item>
/// </list>
/// <para>
/// Each side should derive a session key from the keying material returned by <see cref="EcjpakeParticipant.CalculateKeyingMaterial"/>.
/// The caller is responsible for deriving the session key using a secure key derivation function (KDF).
/// </para><para>
/// Round 3 is an optional key confirmation process.
/// If you do not execute round 3, then there is no assurance that both participants are using the same key.
/// (i.e. if the participants used different passwords, then their session keys will differ.)
/// </para><para>
/// If the round 3 validation succeeds, then the keys are guaranteed to be the same on both sides.
/// </para><para>
/// The symmetric design can easily support the asymmetric cases when one party initiates the communication.
/// e.g. Sometimes the round1 payload and round2 payload may be sent in one pass.
/// Also, in some cases, the key confirmation payload can be sent together with the round2 payload.
/// These are the trivial techniques to optimize the communication.
/// </para><para>
/// The key confirmation process is implemented as specified in
/// <see href="https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Ar3.pdf">NIST SP 800-56A Revision 3</see>,
/// Section 5.9.1 Unilateral Key Confirmation for Key Agreement Schemes.
/// </para><para>
/// This class is stateful and NOT threadsafe.
/// Each instance should only be used for ONE complete J-PAKE exchange
/// (i.e. a new <see cref="EcjpakeParticipant"/> should be constructed for each new J-PAKE exchange).
/// </para><para></para>
/// </remarks>
public partial class EcjpakeParticipant {
	/*
	 * Possible internal states.  Used for state checking.
	 */
	public const int StateInitialized = 0;

	public const int StateRound1Created = 10;

	public const int StateRound1Validated = 20;

	public const int StateRound2Created = 30;

	public const int StateRound2Validated = 40;

	public const int StateKeyCalculated = 50;

	public const int StateRound3Created = 60;

	public const int StateRound3Validated = 70;

	/// <summary>
	/// Unique identifier of this participant.
	/// The two participants in the exchange must NOT share the same id.
	/// </summary>
	private readonly string participantId;

	/// <summary>
	/// Shared secret.  This only contains the secret between construction
	/// and the call to <see cref="EcjpakeParticipant.CalculateKeyingMaterial"/>.
	/// </summary>
	/// <remarks>
	/// i.e. When <see cref="EcjpakeParticipant.CalculateKeyingMaterial"/> is called, this buffer overwritten with 0's,
	/// and the field is set to null.
	/// </remarks>
	private char[] password;

	/// <summary>Digest to use during calculations.</summary>
	private readonly IDigest digest;

	/// <summary>Source of secure random data.</summary>
	private readonly SecureRandom random;

	/// <summary>The participantId of the other participant in this exchange.</summary>
	private string partnerParticipantId;

	private AbstractFpCurve ecCurve;

	private BigInteger q;

	private BigInteger h;

	private BigInteger n;

	private ECPoint g;

	/// <summary>Alice's x1 or Bob's x3.</summary>
	private BigInteger x1;

	/// <summary>Alice's x2 or Bob's x4.</summary>
	private BigInteger x2;

	/// <summary>Alice's g^x1 or Bob's g^x3.</summary>
	private ECPoint gx1;

	/// <summary>Alice's g^x2 or Bob's g^x4.</summary>
	private ECPoint gx2;

	/// <summary>Alice's g^x3 or Bob's g^x1.</summary>
	private ECPoint gx3;

	/// <summary>Alice's g^x4 or Bob's g^x2.</summary>
	private ECPoint gx4;

	/// <summary>Alice's B or Bob's A.</summary>
	private ECPoint b;

	/// <summary>
	/// The current state.
	/// See the <c>STATE_*</c> constants for possible values.
	/// </summary>
	private int state;

	/// <summary>
	/// Convenience constructor for a new <see cref="EcjpakeParticipant"/> that uses
	/// the <see cref="EcjpakeCurves.NistP256"/> elliptic curve,
	/// a SHA-256 digest, and a default <c>SecureRandom</c> implementation.
	/// </summary>
	/// <param name="participantId">
	/// unique identifier of this participant.
	///                      The two participants in the exchange must NOT share the same id.
	/// </param>
	/// <param name="password">
	/// shared secret.
	///                      A defensive copy of this array is made (and cleared once <see cref="EcjpakeParticipant.CalculateKeyingMaterial"/> is called).
	///                      Caller should clear the input password as soon as possible.
	/// </param>
	/// <remarks>
	/// <para>
	/// After construction, the <see cref="EcjpakeParticipant.State">state</see> will be  <see cref="EcjpakeParticipant.StateInitialized"/>.</para><para>Throws <c>NullPointerException</c> if any argument is null</para><para>Throws <c>IllegalArgumentException</c> if password is empty</para>
	/// </remarks>
	public EcjpakeParticipant(string participantId, char[] password) : this(participantId, password, EcjpakeCurves.NistP256) {
	}

	/// <summary>
	/// Convenience constructor for a new <see cref="EcjpakeParticipant"/> that uses
	/// a SHA-256 digest and a default <c>SecureRandom</c> implementation.
	/// </summary>
	/// <param name="participantId">
	/// unique identifier of this participant.
	///                      The two participants in the exchange must NOT share the same id.
	/// </param>
	/// <param name="password">
	/// shared secret.
	///                      A defensive copy of this array is made (and cleared once <see cref="EcjpakeParticipant.CalculateKeyingMaterial"/> is called).
	///                      Caller should clear the input password as soon as possible.
	/// </param>
	/// <param name="curve">
	/// elliptic curve
	///                      See <see cref="EcjpakeCurves"/> for standard curves.
	/// </param>
	/// <remarks>
	/// <para>
	/// After construction, the <see cref="EcjpakeParticipant.State">state</see> will be  <see cref="EcjpakeParticipant.StateInitialized"/>.</para><para>Throws <c>NullPointerException</c> if any argument is null</para><para>Throws <c>IllegalArgumentException</c> if password is empty</para>
	/// </remarks>
	public EcjpakeParticipant(string participantId, char[] password, EcjpakeCurve curve) : this(participantId, password, curve, Sha256Digest.NewInstance(), CryptoServicesRegistrar.SecureRandom) {
	}

	/// <summary>Construct a new <see cref="EcjpakeParticipant"/>.</summary>
	/// <param name="participantId">
	/// unique identifier of this participant.
	///                      The two participants in the exchange must NOT share the same id.
	/// </param>
	/// <param name="password">
	/// shared secret.
	///                      A defensive copy of this array is made (and cleared once <see cref="EcjpakeParticipant.CalculateKeyingMaterial"/> is called).
	///                      Caller should clear the input password as soon as possible.
	/// </param>
	/// <param name="curve">
	/// elliptic curve.
	///                      See <see cref="EcjpakeCurves"/> for standard curves
	/// </param>
	/// <param name="digest">
	/// digest to use during zero knowledge proofs and key confirmation (SHA-256 or stronger preferred)
	/// </param>
	/// <param name="random">source of secure random data for x1 and x2, and for the zero knowledge proofs</param>
	/// <remarks>
	/// <para>
	/// After construction, the <see cref="EcjpakeParticipant.State">state</see> will be  <see cref="EcjpakeParticipant.StateInitialized"/>.</para><para>Throws <c>NullPointerException</c> if any argument is null</para><para>Throws <c>IllegalArgumentException</c> if password is empty</para>
	/// </remarks>
	public EcjpakeParticipant(string participantId, char[] password, EcjpakeCurve curve, IDigest digest, SecureRandom random) {
		EcjpakeUtil.ValidateNotNull(participantId, "participantId");
		EcjpakeUtil.ValidateNotNull(password, "password");
		EcjpakeUtil.ValidateNotNull(curve, "curve params");
		EcjpakeUtil.ValidateNotNull(digest, "digest");
		EcjpakeUtil.ValidateNotNull(random, "random");
		if (password.Length == 0) {
			throw new System.ArgumentException("Password must not be empty.");
		}
		this.participantId = participantId;
		/*
		 * Create a defensive copy so as to fully encapsulate the password.
		 *
		 * This array will contain the password for the lifetime of this
		 * participant BEFORE {@link #calculateKeyingMaterial()} is called.
		 *
		 * i.e. When {@link #calculateKeyingMaterial()} is called, the array will be cleared
		 * in order to remove the password from memory.
		 *
		 * The caller is responsible for clearing the original password array
		 * given as input to this constructor.
		 */
		this.password = Arrays.CopyOf(password, password.Length);
		this.ecCurve = curve.Curve;
		this.g = curve.G;
		this.h = curve.H;
		this.n = curve.N;
		this.q = curve.Q;
		this.digest = digest;
		this.random = random;
		this.state = StateInitialized;
	}

	/// <summary>
	/// Gets the current state of this participant.
	/// See the <c>STATE_*</c> constants for possible values.
	/// </summary>
	public virtual int State {
		get {
			return this.state;
		}
	}

	/// <summary>Creates and returns the payload to send to the other participant during round 1.</summary>
	/// <remarks>
	/// After execution, the <see cref="EcjpakeParticipant.State">state</see> will be  <see cref="EcjpakeParticipant.StateRound1Created"/>.
	/// </remarks>
	public virtual EcjpakeRound1Payload CreateRound1PayloadToSend() {
		if (this.state >= StateRound1Created) {
			throw new System.InvalidOperationException("Round1 payload already created for " + participantId);
		}
		this.x1 = EcjpakeUtil.GenerateX1(n, random);
		this.x2 = EcjpakeUtil.GenerateX1(n, random);
		this.gx1 = EcjpakeUtil.CalculateGx(g, x1);
		this.gx2 = EcjpakeUtil.CalculateGx(g, x2);
		ECSchnorrZkp knowledgeProofForX1 = EcjpakeUtil.CalculateZeroKnowledgeProof(g, n, x1, gx1, digest, participantId, random);
		ECSchnorrZkp knowledgeProofForX2 = EcjpakeUtil.CalculateZeroKnowledgeProof(g, n, x2, gx2, digest, participantId, random);
		this.state = StateRound1Created;
		return new EcjpakeRound1Payload(participantId, gx1, gx2, knowledgeProofForX1, knowledgeProofForX2);
	}

	/// <summary>Validates the payload received from the other participant during round 1.</summary>
	/// <exception cref="CryptoException">if validation fails.</exception>
	/// <remarks>
	/// <para>
	/// Must be called prior to <see cref="EcjpakeParticipant.CreateRound2PayloadToSend"/>.
	/// </para><para>
	/// After execution, the <see cref="EcjpakeParticipant.State">state</see> will be  <see cref="EcjpakeParticipant.StateRound1Validated"/>.</para><para>Throws <c>IllegalStateException</c> if called multiple times.</para>
	/// </remarks>
	public virtual void ValidateRound1PayloadReceived(EcjpakeRound1Payload round1PayloadReceived) {
		if (this.state >= StateRound1Validated) {
			throw new System.InvalidOperationException("Validation already attempted for round1 payload for" + participantId);
		}
		this.partnerParticipantId = round1PayloadReceived.ParticipantId;
		this.gx3 = round1PayloadReceived.Gx1;
		this.gx4 = round1PayloadReceived.Gx2;
		ECSchnorrZkp knowledgeProofForX3 = round1PayloadReceived.KnowledgeProofForX1;
		ECSchnorrZkp knowledgeProofForX4 = round1PayloadReceived.KnowledgeProofForX2;
		EcjpakeUtil.ValidateParticipantIdsDiffer(participantId, round1PayloadReceived.ParticipantId);
		EcjpakeUtil.ValidateZeroKnowledgeProof(g, gx3, knowledgeProofForX3, q, n, ecCurve, h, round1PayloadReceived.ParticipantId, digest);
		EcjpakeUtil.ValidateZeroKnowledgeProof(g, gx4, knowledgeProofForX4, q, n, ecCurve, h, round1PayloadReceived.ParticipantId, digest);
		this.state = StateRound1Validated;
	}

	/// <summary>Creates and returns the payload to send to the other participant during round 2.</summary>
	/// <remarks>
	/// <para>
	/// <see cref="EcjpakeParticipant.ValidateRound1PayloadReceived"/> must be called prior to this method.
	/// </para><para>
	/// After execution, the <see cref="EcjpakeParticipant.State">state</see> will be  <see cref="EcjpakeParticipant.StateRound2Created"/>.</para><para>Throws <c>IllegalStateException</c> if called prior to <see cref="EcjpakeParticipant.ValidateRound1PayloadReceived"/>, or multiple times</para>
	/// </remarks>
	public virtual EcjpakeRound2Payload CreateRound2PayloadToSend() {
		if (this.state >= StateRound2Created) {
			throw new System.InvalidOperationException("Round2 payload already created for " + this.participantId);
		}
		if (this.state < StateRound1Validated) {
			throw new System.InvalidOperationException("Round1 payload must be validated prior to creating Round2 payload for " + this.participantId);
		}
		ECPoint gA = EcjpakeUtil.CalculateGA(gx1, gx3, gx4);
		BigInteger s = CalculateS();
		BigInteger x2s = EcjpakeUtil.CalculateX2s(n, x2, s);
		ECPoint A = EcjpakeUtil.CalculateA(gA, x2s);
		ECSchnorrZkp knowledgeProofForX2s = EcjpakeUtil.CalculateZeroKnowledgeProof(gA, n, x2s, A, digest, participantId, random);
		this.state = StateRound2Created;
		return new EcjpakeRound2Payload(participantId, A, knowledgeProofForX2s);
	}

	/// <summary>Validates the payload received from the other participant during round 2.</summary>
	/// <exception cref="CryptoException">if validation fails.</exception>
	/// <remarks>
	/// <para>
	/// Note that this DOES NOT detect a non-common password.
	/// The only indication of a non-common password is through derivation
	/// of different keys (which can be detected explicitly by executing round 3 and round 4)
	/// </para><para>
	/// Must be called prior to <see cref="EcjpakeParticipant.CalculateKeyingMaterial"/>.
	/// </para><para>
	/// After execution, the <see cref="EcjpakeParticipant.State">state</see> will be  <see cref="EcjpakeParticipant.StateRound2Validated"/>.</para><para>Throws <c>IllegalStateException</c> if called prior to <see cref="EcjpakeParticipant.ValidateRound1PayloadReceived"/>, or multiple times</para>
	/// </remarks>
	public virtual void ValidateRound2PayloadReceived(EcjpakeRound2Payload round2PayloadReceived) {
		if (this.state >= StateRound2Validated) {
			throw new System.InvalidOperationException("Validation already attempted for round2 payload for" + participantId);
		}
		if (this.state < StateRound1Validated) {
			throw new System.InvalidOperationException("Round1 payload must be validated prior to validating Round2 payload for " + this.participantId);
		}
		ECPoint gB = EcjpakeUtil.CalculateGA(gx3, gx1, gx2);
		this.b = round2PayloadReceived.A;
		ECSchnorrZkp knowledgeProofForX4s = round2PayloadReceived.KnowledgeProofForX2s;
		EcjpakeUtil.ValidateParticipantIdsDiffer(participantId, round2PayloadReceived.ParticipantId);
		EcjpakeUtil.ValidateParticipantIdsEqual(this.partnerParticipantId, round2PayloadReceived.ParticipantId);
		EcjpakeUtil.ValidateZeroKnowledgeProof(gB, b, knowledgeProofForX4s, q, n, ecCurve, h, round2PayloadReceived.ParticipantId, digest);
		this.state = StateRound2Validated;
	}

	/// <summary>
	/// Calculates and returns the key material.
	/// A session key must be derived from this key material using a secure key derivation function (KDF).
	/// The KDF used to derive the key is handled externally (i.e. not by <see cref="EcjpakeParticipant"/>).
	/// </summary>
	/// <remarks>
	/// <para>
	/// The keying material will be identical for each participant if and only if
	/// each participant's password is the same.  i.e. If the participants do not
	/// share the same password, then each participant will derive a different key.
	/// Therefore, if you immediately start using a key derived from
	/// the keying material, then you must handle detection of incorrect keys.
	/// If you want to handle this detection explicitly, you can optionally perform
	/// rounds 3 and 4.  See <see cref="EcjpakeParticipant"/> for details on how to execute
	/// rounds 3 and 4.
	/// </para><para>
	/// The keying material will be in the range <c>[0, n-1]</c>.
	/// </para><para>
	/// <see cref="EcjpakeParticipant.ValidateRound2PayloadReceived"/> must be called prior to this method.
	/// </para><para>
	/// As a side effect, the internal <c>password</c> array is cleared, since it is no longer needed.
	/// </para><para>
	/// After execution, the <see cref="EcjpakeParticipant.State">state</see> will be  <see cref="EcjpakeParticipant.StateKeyCalculated"/>.</para><para>Throws <c>IllegalStateException</c> if called prior to <see cref="EcjpakeParticipant.ValidateRound2PayloadReceived"/>,
	///                               or if called multiple times.</para>
	/// </remarks>
	public virtual BigInteger CalculateKeyingMaterial() {
		if (this.state >= StateKeyCalculated) {
			throw new System.InvalidOperationException("Key already calculated for " + participantId);
		}
		if (this.state < StateRound2Validated) {
			throw new System.InvalidOperationException("Round2 payload must be validated prior to creating key for " + participantId);
		}
		BigInteger s = CalculateS();
		/*
		 * Clear the password array from memory, since we don't need it anymore.
		 *
		 * Also set the field to null as a flag to indicate that the key has already been calculated.
		 */
		Arrays.Fill(password, unchecked((char)(0)));
		this.password = null;
		BigInteger keyingMaterial = EcjpakeUtil.CalculateKeyingMaterial(n, gx4, x2, s, b);
		/*
		 * Clear the ephemeral private key fields as well.
		 * Note that we're relying on the garbage collector to do its job to clean these up.
		 * The old objects will hang around in memory until the garbage collector destroys them.
		 *
		 * If the ephemeral private keys x1 and x2 are leaked,
		 * the attacker might be able to brute-force the password.
		 */
		this.x1 = null;
		this.x2 = null;
		this.b = null;
		/*
		 * Do not clear gx* yet, since those are needed by round 3.
		 */
		this.state = StateKeyCalculated;
		return keyingMaterial;
	}

	/// <summary>Creates and returns the payload to send to the other participant during round 3.</summary>
	/// <param name="keyingMaterial">The keying material as returned from <see cref="EcjpakeParticipant.CalculateKeyingMaterial"/>.</param>
	/// <remarks>
	/// <para>
	/// See <see cref="EcjpakeParticipant"/> for more details on round 3.
	/// </para><para>
	/// After execution, the <see cref="EcjpakeParticipant.State">state</see> will be  <see cref="EcjpakeParticipant.StateRound3Created"/>.</para><para>Throws <c>IllegalStateException</c> if called prior to <see cref="EcjpakeParticipant.CalculateKeyingMaterial"/>, or multiple times</para>
	/// </remarks>
	public virtual EcjpakeRound3Payload CreateRound3PayloadToSend(BigInteger keyingMaterial) {
		if (this.state >= StateRound3Created) {
			throw new System.InvalidOperationException("Round3 payload already created for " + this.participantId);
		}
		if (this.state < StateKeyCalculated) {
			throw new System.InvalidOperationException("Keying material must be calculated prior to creating Round3 payload for " + this.participantId);
		}
		BigInteger macTag = EcjpakeUtil.CalculateMacTag(this.participantId, this.partnerParticipantId, this.gx1, this.gx2, this.gx3, this.gx4, keyingMaterial, this.digest);
		this.state = StateRound3Created;
		return new EcjpakeRound3Payload(participantId, macTag);
	}

	/// <summary>Validates the payload received from the other participant during round 3.</summary>
	/// <param name="round3PayloadReceived">The round 3 payload received from the other participant.</param>
	/// <param name="keyingMaterial">The keying material as returned from <see cref="EcjpakeParticipant.CalculateKeyingMaterial"/>.</param>
	/// <exception cref="CryptoException">if validation fails.</exception>
	/// <remarks>
	/// <para>
	/// See <see cref="EcjpakeParticipant"/> for more details on round 3.
	/// </para><para>
	/// After execution, the <see cref="EcjpakeParticipant.State">state</see> will be <see cref="EcjpakeParticipant.StateRound3Validated"/>.</para><para>Throws <c>IllegalStateException</c> if called prior to <see cref="EcjpakeParticipant.CalculateKeyingMaterial"/>, or multiple times</para>
	/// </remarks>
	public virtual void ValidateRound3PayloadReceived(EcjpakeRound3Payload round3PayloadReceived, BigInteger keyingMaterial) {
		if (this.state >= StateRound3Validated) {
			throw new System.InvalidOperationException("Validation already attempted for round3 payload for" + participantId);
		}
		if (this.state < StateKeyCalculated) {
			throw new System.InvalidOperationException("Keying material must be calculated validated prior to validating Round3 payload for " + this.participantId);
		}
		EcjpakeUtil.ValidateParticipantIdsDiffer(participantId, round3PayloadReceived.ParticipantId);
		EcjpakeUtil.ValidateParticipantIdsEqual(this.partnerParticipantId, round3PayloadReceived.ParticipantId);
		EcjpakeUtil.ValidateMacTag(this.participantId, this.partnerParticipantId, this.gx1, this.gx2, this.gx3, this.gx4, keyingMaterial, this.digest, round3PayloadReceived.MacTag);
		/*
		 * Clear the rest of the fields.
		 */
		this.gx1 = null;
		this.gx2 = null;
		this.gx3 = null;
		this.gx4 = null;
		this.state = StateRound3Validated;
	}

	private BigInteger CalculateS() {
		try {
			return EcjpakeUtil.CalculateS(n, password);
		}
		catch (CryptoException e) {
			throw Exceptions.IllegalStateException(e.Message, e);
		}
	}
}
