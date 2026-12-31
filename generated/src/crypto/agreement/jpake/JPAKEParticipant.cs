namespace Org.BouncyCastle.Crypto.Agreement.JPake;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;

/// <summary>A participant in a Password Authenticated Key Exchange by Juggling (J-PAKE) exchange.</summary>
/// <remarks>
/// <para>
/// The J-PAKE exchange is defined by Feng Hao and Peter Ryan in the paper
/// <see href="https://grouper.ieee.org/groups/1363/Research/contributions/hao-ryan-2008.pdf">
/// "Password Authenticated Key Exchange by Juggling, 2008."</see>
/// </para><para>
/// The J-PAKE protocol is symmetric.
/// There is no notion of a client or server, but rather just two participants.
/// An instance of <see cref="JPakeParticipant"/> represents one participant, and
/// is the primary interface for executing the exchange.
/// </para><para>
/// To execute an exchange, construct a <see cref="JPakeParticipant"/> on each end,
/// and call the following 7 methods
/// (once and only once, in the given order, for each participant, sending messages between them as described):
/// </para><list type="number">
/// <item><description><see cref="JPakeParticipant.CreateRound1PayloadToSend"/> - and send the payload to the other participant</description></item>
/// <item><description><see cref="JPakeParticipant.ValidateRound1PayloadReceived"/> - use the payload received from the other participant</description></item>
/// <item><description><see cref="JPakeParticipant.CreateRound2PayloadToSend"/> - and send the payload to the other participant</description></item>
/// <item><description><see cref="JPakeParticipant.ValidateRound2PayloadReceived"/> - use the payload received from the other participant</description></item>
/// <item><description><see cref="JPakeParticipant.CalculateKeyingMaterial"/></description></item>
/// <item><description><see cref="JPakeParticipant.CreateRound3PayloadToSend"/> - and send the payload to the other participant</description></item>
/// <item><description><see cref="JPakeParticipant.ValidateRound3PayloadReceived"/> - use the payload received from the other participant</description></item>
/// </list>
/// <para>
/// Each side should derive a session key from the keying material returned by <see cref="JPakeParticipant.CalculateKeyingMaterial"/>.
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
/// <see href="https://csrc.nist.gov/publications/nistpubs/800-56A/SP800-56A_Revision1_Mar08-2007.pdf">NIST SP 800-56A Revision 1</see>,
/// Section 8.2 Unilateral Key Confirmation for Key Agreement Schemes.
/// </para><para>
/// This class is stateful and NOT threadsafe.
/// Each instance should only be used for ONE complete J-PAKE exchange
/// (i.e. a new <see cref="JPakeParticipant"/> should be constructed for each new J-PAKE exchange).
/// </para><para></para>
/// </remarks>
public partial class JPakeParticipant {
	/*
	 * Possible internal states.  Used for state checking.
	 */
	public static readonly int StateInitialized = 0;

	public static readonly int StateRound1Created = 10;

	public static readonly int StateRound1Validated = 20;

	public static readonly int StateRound2Created = 30;

	public static readonly int StateRound2Validated = 40;

	public static readonly int StateKeyCalculated = 50;

	public static readonly int StateRound3Created = 60;

	public static readonly int StateRound3Validated = 70;

	/// <summary>
	/// Unique identifier of this participant.
	/// The two participants in the exchange must NOT share the same id.
	/// </summary>
	private readonly string participantId;

	/// <summary>
	/// Shared secret.  This only contains the secret between construction
	/// and the call to <see cref="JPakeParticipant.CalculateKeyingMaterial"/>.
	/// </summary>
	/// <remarks>
	/// i.e. When <see cref="JPakeParticipant.CalculateKeyingMaterial"/> is called, this buffer overwritten with 0's,
	/// and the field is set to null.
	/// </remarks>
	private char[] password;

	/// <summary>Digest to use during calculations.</summary>
	private readonly IDigest digest;

	/// <summary>Source of secure random data.</summary>
	private readonly SecureRandom random;

	private readonly BigInteger p;

	private readonly BigInteger q;

	private readonly BigInteger g;

	/// <summary>The participantId of the other participant in this exchange.</summary>
	private string partnerParticipantId;

	/// <summary>Alice's x1 or Bob's x3.</summary>
	private BigInteger x1;

	/// <summary>Alice's x2 or Bob's x4.</summary>
	private BigInteger x2;

	/// <summary>Alice's g^x1 or Bob's g^x3.</summary>
	private BigInteger gx1;

	/// <summary>Alice's g^x2 or Bob's g^x4.</summary>
	private BigInteger gx2;

	/// <summary>Alice's g^x3 or Bob's g^x1.</summary>
	private BigInteger gx3;

	/// <summary>Alice's g^x4 or Bob's g^x2.</summary>
	private BigInteger gx4;

	/// <summary>Alice's B or Bob's A.</summary>
	private BigInteger b;

	/// <summary>
	/// The current state.
	/// See the <c>STATE_*</c> constants for possible values.
	/// </summary>
	private int state;

	/// <summary>
	/// Convenience constructor for a new <see cref="JPakeParticipant"/> that uses
	/// the <see cref="JPakePrimeOrderGroups.Nist3072"/> prime order group,
	/// a SHA-256 digest, and a default <c>SecureRandom</c> implementation.
	/// </summary>
	/// <param name="participantId">
	/// unique identifier of this participant.
	///                      The two participants in the exchange must NOT share the same id.
	/// </param>
	/// <param name="password">
	/// shared secret.
	///                      A defensive copy of this array is made (and cleared once <see cref="JPakeParticipant.CalculateKeyingMaterial"/> is called).
	///                      Caller should clear the input password as soon as possible.
	/// </param>
	/// <remarks>
	/// <para>
	/// After construction, the <see cref="JPakeParticipant.State">state</see> will be  <see cref="JPakeParticipant.StateInitialized"/>.</para><para>Throws <c>NullPointerException</c> if any argument is null</para><para>Throws <c>IllegalArgumentException</c> if password is empty</para>
	/// </remarks>
	public JPakeParticipant(string participantId, char[] password) : this(participantId, password, JPakePrimeOrderGroups.Nist3072) {
	}

	/// <summary>
	/// Convenience constructor for a new <see cref="JPakeParticipant"/> that uses
	/// a SHA-256 digest and a default <c>SecureRandom</c> implementation.
	/// </summary>
	/// <param name="participantId">
	/// unique identifier of this participant.
	///                      The two participants in the exchange must NOT share the same id.
	/// </param>
	/// <param name="password">
	/// shared secret.
	///                      A defensive copy of this array is made (and cleared once <see cref="JPakeParticipant.CalculateKeyingMaterial"/> is called).
	///                      Caller should clear the input password as soon as possible.
	/// </param>
	/// <param name="group">
	/// prime order group.
	///                      See <see cref="JPakePrimeOrderGroups"/> for standard groups
	/// </param>
	/// <remarks>
	/// <para>
	/// After construction, the <see cref="JPakeParticipant.State">state</see> will be  <see cref="JPakeParticipant.StateInitialized"/>.</para><para>Throws <c>NullPointerException</c> if any argument is null</para><para>Throws <c>IllegalArgumentException</c> if password is empty</para>
	/// </remarks>
	public JPakeParticipant(string participantId, char[] password, JPakePrimeOrderGroup group) : this(participantId, password, group, Sha256Digest.NewInstance(), CryptoServicesRegistrar.SecureRandom) {
	}

	/// <summary>Construct a new <see cref="JPakeParticipant"/>.</summary>
	/// <param name="participantId">
	/// unique identifier of this participant.
	///                      The two participants in the exchange must NOT share the same id.
	/// </param>
	/// <param name="password">
	/// shared secret.
	///                      A defensive copy of this array is made (and cleared once <see cref="JPakeParticipant.CalculateKeyingMaterial"/> is called).
	///                      Caller should clear the input password as soon as possible.
	/// </param>
	/// <param name="group">
	/// prime order group.
	///                      See <see cref="JPakePrimeOrderGroups"/> for standard groups
	/// </param>
	/// <param name="digest">
	/// digest to use during zero knowledge proofs and key confirmation (SHA-256 or stronger preferred)
	/// </param>
	/// <param name="random">source of secure random data for x1 and x2, and for the zero knowledge proofs</param>
	/// <remarks>
	/// <para>
	/// After construction, the <see cref="JPakeParticipant.State">state</see> will be  <see cref="JPakeParticipant.StateInitialized"/>.</para><para>Throws <c>NullPointerException</c> if any argument is null</para><para>Throws <c>IllegalArgumentException</c> if password is empty</para>
	/// </remarks>
	public JPakeParticipant(string participantId, char[] password, JPakePrimeOrderGroup group, IDigest digest, SecureRandom random) {
		JPakeUtilities.ValidateNotNull(participantId, "participantId");
		JPakeUtilities.ValidateNotNull(password, "password");
		JPakeUtilities.ValidateNotNull(group, "p");
		JPakeUtilities.ValidateNotNull(digest, "digest");
		JPakeUtilities.ValidateNotNull(random, "random");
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
		this.p = group.P;
		this.q = group.Q;
		this.g = group.G;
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
	/// After execution, the <see cref="JPakeParticipant.State">state</see> will be  <see cref="JPakeParticipant.StateRound1Created"/>.
	/// </remarks>
	public virtual JPakeRound1Payload CreateRound1PayloadToSend() {
		if (this.state >= StateRound1Created) {
			throw new System.InvalidOperationException("Round1 payload already created for " + participantId);
		}
		this.x1 = JPakeUtilities.GenerateX1(q, random);
		this.x2 = JPakeUtilities.GenerateX2(q, random);
		this.gx1 = JPakeUtilities.CalculateGx(p, q, g, x1, random);
		this.gx2 = JPakeUtilities.CalculateGx(p, q, g, x2, random);
		BigInteger[] knowledgeProofForX1 = JPakeUtilities.CalculateZeroKnowledgeProof(p, q, g, gx1, x1, participantId, digest, random);
		BigInteger[] knowledgeProofForX2 = JPakeUtilities.CalculateZeroKnowledgeProof(p, q, g, gx2, x2, participantId, digest, random);
		this.state = StateRound1Created;
		return new JPakeRound1Payload(participantId, gx1, gx2, knowledgeProofForX1, knowledgeProofForX2);
	}

	/// <summary>Validates the payload received from the other participant during round 1.</summary>
	/// <exception cref="CryptoException">if validation fails.</exception>
	/// <remarks>
	/// <para>
	/// Must be called prior to <see cref="JPakeParticipant.CreateRound2PayloadToSend"/>.
	/// </para><para>
	/// After execution, the <see cref="JPakeParticipant.State">state</see> will be  <see cref="JPakeParticipant.StateRound1Validated"/>.</para><para>Throws <c>IllegalStateException</c> if called multiple times.</para>
	/// </remarks>
	public virtual void ValidateRound1PayloadReceived(JPakeRound1Payload round1PayloadReceived) {
		if (this.state >= StateRound1Validated) {
			throw new System.InvalidOperationException("Validation already attempted for round1 payload for" + participantId);
		}
		this.partnerParticipantId = round1PayloadReceived.ParticipantId;
		this.gx3 = round1PayloadReceived.Gx1;
		this.gx4 = round1PayloadReceived.Gx2;
		BigInteger[] knowledgeProofForX3 = round1PayloadReceived.KnowledgeProofForX1;
		BigInteger[] knowledgeProofForX4 = round1PayloadReceived.KnowledgeProofForX2;
		JPakeUtilities.ValidateParticipantIdsDiffer(participantId, round1PayloadReceived.ParticipantId);
		JPakeUtilities.ValidateGx4(gx4);
		JPakeUtilities.ValidateZeroKnowledgeProof(p, q, g, gx3, knowledgeProofForX3, round1PayloadReceived.ParticipantId, digest);
		JPakeUtilities.ValidateZeroKnowledgeProof(p, q, g, gx4, knowledgeProofForX4, round1PayloadReceived.ParticipantId, digest);
		this.state = StateRound1Validated;
	}

	/// <summary>Creates and returns the payload to send to the other participant during round 2.</summary>
	/// <remarks>
	/// <para>
	/// <see cref="JPakeParticipant.ValidateRound1PayloadReceived"/> must be called prior to this method.
	/// </para><para>
	/// After execution, the <see cref="JPakeParticipant.State">state</see> will be  <see cref="JPakeParticipant.StateRound2Created"/>.</para><para>Throws <c>IllegalStateException</c> if called prior to <see cref="JPakeParticipant.ValidateRound1PayloadReceived"/>, or multiple times</para>
	/// </remarks>
	public virtual JPakeRound2Payload CreateRound2PayloadToSend() {
		if (this.state >= StateRound2Created) {
			throw new System.InvalidOperationException("Round2 payload already created for " + this.participantId);
		}
		if (this.state < StateRound1Validated) {
			throw new System.InvalidOperationException("Round1 payload must be validated prior to creating Round2 payload for " + this.participantId);
		}
		BigInteger gA = JPakeUtilities.CalculateGA(p, gx1, gx3, gx4);
		BigInteger s = CalculateS();
		BigInteger x2s = JPakeUtilities.CalculateX2s(q, x2, s);
		BigInteger A = JPakeUtilities.CalculateA(p, q, gA, x2s, random);
		BigInteger[] knowledgeProofForX2s = JPakeUtilities.CalculateZeroKnowledgeProof(p, q, gA, A, x2s, participantId, digest, random);
		this.state = StateRound2Created;
		return new JPakeRound2Payload(participantId, A, knowledgeProofForX2s);
	}

	/// <summary>Validates the payload received from the other participant during round 2.</summary>
	/// <exception cref="CryptoException">if validation fails.</exception>
	/// <remarks>
	/// <para>
	/// Note that this DOES NOT detect a non-common password.
	/// The only indication of a non-common password is through derivation
	/// of different keys (which can be detected explicitly by executing round 3 and round 4)
	/// </para><para>
	/// Must be called prior to <see cref="JPakeParticipant.CalculateKeyingMaterial"/>.
	/// </para><para>
	/// After execution, the <see cref="JPakeParticipant.State">state</see> will be  <see cref="JPakeParticipant.StateRound2Validated"/>.</para><para>Throws <c>IllegalStateException</c> if called prior to <see cref="JPakeParticipant.ValidateRound1PayloadReceived"/>, or multiple times</para>
	/// </remarks>
	public virtual void ValidateRound2PayloadReceived(JPakeRound2Payload round2PayloadReceived) {
		if (this.state >= StateRound2Validated) {
			throw new System.InvalidOperationException("Validation already attempted for round2 payload for" + participantId);
		}
		if (this.state < StateRound1Validated) {
			throw new System.InvalidOperationException("Round1 payload must be validated prior to validating Round2 payload for " + this.participantId);
		}
		BigInteger gB = JPakeUtilities.CalculateGA(p, gx3, gx1, gx2);
		this.b = round2PayloadReceived.A;
		BigInteger[] knowledgeProofForX4s = round2PayloadReceived.KnowledgeProofForX2s;
		JPakeUtilities.ValidateParticipantIdsDiffer(participantId, round2PayloadReceived.ParticipantId);
		JPakeUtilities.ValidateParticipantIdsEqual(this.partnerParticipantId, round2PayloadReceived.ParticipantId);
		JPakeUtilities.ValidateGa(gB);
		JPakeUtilities.ValidateZeroKnowledgeProof(p, q, gB, b, knowledgeProofForX4s, round2PayloadReceived.ParticipantId, digest);
		this.state = StateRound2Validated;
	}

	/// <summary>
	/// Calculates and returns the key material.
	/// A session key must be derived from this key material using a secure key derivation function (KDF).
	/// The KDF used to derive the key is handled externally (i.e. not by <see cref="JPakeParticipant"/>).
	/// </summary>
	/// <remarks>
	/// <para>
	/// The keying material will be identical for each participant if and only if
	/// each participant's password is the same.  i.e. If the participants do not
	/// share the same password, then each participant will derive a different key.
	/// Therefore, if you immediately start using a key derived from
	/// the keying material, then you must handle detection of incorrect keys.
	/// If you want to handle this detection explicitly, you can optionally perform
	/// rounds 3 and 4.  See <see cref="JPakeParticipant"/> for details on how to execute
	/// rounds 3 and 4.
	/// </para><para>
	/// The keying material will be in the range <c>[0, p-1]</c>.
	/// </para><para>
	/// <see cref="JPakeParticipant.ValidateRound2PayloadReceived"/> must be called prior to this method.
	/// </para><para>
	/// As a side effect, the internal <c>password</c> array is cleared, since it is no longer needed.
	/// </para><para>
	/// After execution, the <see cref="JPakeParticipant.State">state</see> will be  <see cref="JPakeParticipant.StateKeyCalculated"/>.</para><para>Throws <c>IllegalStateException</c> if called prior to <see cref="JPakeParticipant.ValidateRound2PayloadReceived"/>,
	/// or if called multiple times.</para>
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
		BigInteger keyingMaterial = JPakeUtilities.CalculateKeyingMaterial(p, q, gx4, x2, s, b, random);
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
	/// <param name="keyingMaterial">The keying material as returned from <see cref="JPakeParticipant.CalculateKeyingMaterial"/>.</param>
	/// <remarks>
	/// <para>
	/// See <see cref="JPakeParticipant"/> for more details on round 3.
	/// </para><para>
	/// After execution, the <see cref="JPakeParticipant.State">state</see> will be  <see cref="JPakeParticipant.StateRound3Created"/>.</para><para>Throws <c>IllegalStateException</c> if called prior to <see cref="JPakeParticipant.CalculateKeyingMaterial"/>, or multiple times</para>
	/// </remarks>
	public virtual JPakeRound3Payload CreateRound3PayloadToSend(BigInteger keyingMaterial) {
		if (this.state >= StateRound3Created) {
			throw new System.InvalidOperationException("Round3 payload already created for " + this.participantId);
		}
		if (this.state < StateKeyCalculated) {
			throw new System.InvalidOperationException("Keying material must be calculated prior to creating Round3 payload for " + this.participantId);
		}
		BigInteger macTag = JPakeUtilities.CalculateMacTag(this.participantId, this.partnerParticipantId, this.gx1, this.gx2, this.gx3, this.gx4, keyingMaterial, this.digest);
		this.state = StateRound3Created;
		return new JPakeRound3Payload(participantId, macTag);
	}

	/// <summary>Validates the payload received from the other participant during round 3.</summary>
	/// <param name="round3PayloadReceived">The round 3 payload received from the other participant.</param>
	/// <param name="keyingMaterial">The keying material as returned from <see cref="JPakeParticipant.CalculateKeyingMaterial"/>.</param>
	/// <exception cref="CryptoException">if validation fails.</exception>
	/// <remarks>
	/// <para>
	/// See <see cref="JPakeParticipant"/> for more details on round 3.
	/// </para><para>
	/// After execution, the <see cref="JPakeParticipant.State">state</see> will be <see cref="JPakeParticipant.StateRound3Validated"/>.</para><para>Throws <c>IllegalStateException</c> if called prior to <see cref="JPakeParticipant.CalculateKeyingMaterial"/>, or multiple times</para>
	/// </remarks>
	public virtual void ValidateRound3PayloadReceived(JPakeRound3Payload round3PayloadReceived, BigInteger keyingMaterial) {
		if (this.state >= StateRound3Validated) {
			throw new System.InvalidOperationException("Validation already attempted for round3 payload for" + participantId);
		}
		if (this.state < StateKeyCalculated) {
			throw new System.InvalidOperationException("Keying material must be calculated validated prior to validating Round3 payload for " + this.participantId);
		}
		JPakeUtilities.ValidateParticipantIdsDiffer(participantId, round3PayloadReceived.ParticipantId);
		JPakeUtilities.ValidateParticipantIdsEqual(this.partnerParticipantId, round3PayloadReceived.ParticipantId);
		JPakeUtilities.ValidateMacTag(this.participantId, this.partnerParticipantId, this.gx1, this.gx2, this.gx3, this.gx4, keyingMaterial, this.digest, round3PayloadReceived.MacTag);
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
			return JPakeUtilities.CalculateS(q, password);
		}
		catch (CryptoException e) {
			throw Exceptions.IllegalStateException(e.Message, e);
		}
	}
}
