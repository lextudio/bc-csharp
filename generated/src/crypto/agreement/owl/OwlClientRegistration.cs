namespace Org.BouncyCastle.Crypto.Agreement.Owl;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;

/// <summary>A client in the Owl key exchange protocol specifically for the user registration phase.</summary>
/// <remarks>
/// <para>
/// There is one client and one server communicating between each other.
/// An instance of <see cref="OwlServerRegistration"/> represents one server, and
/// an instance of <see cref="OwlClientRegistration"/> represents one client.
/// These together make up the main machine through which user registration is facilitated.
/// </para><para>
/// To execute the registration, construct an <see cref="OwlServerRegistration"/> on the server end,
/// and construct an <see cref="OwlClientRegistration"/> on the client end.
/// Each Owl registration will need a new and distinct <see cref="OwlServerRegistration"/> and <see cref="OwlClientRegistration"/>.
/// You cannot use the same <see cref="OwlServerRegistration"/> or <see cref="OwlClientRegistration"/> for multiple exchanges.
/// </para><para>
/// For user login go to <see cref="OwlClient"/> and <see cref="OwlServer"/>.
/// To execute the user registration phase, both
/// <see cref="OwlServerRegistration"/> and <see cref="OwlClientRegistration"/> must be constructed.
/// </para><para>
/// The following communication between <see cref="OwlServerRegistration"/> and <see cref="OwlClientRegistration"/>, must be
/// facilitated over a secure communications channel as the leakage of the payload sent,
/// would allow an attacker to reconstruct the secret password.
/// </para><para>
/// Call the following methods in this order, the client initiates every exchange.
/// </para><list type="bullet">
/// <item><description> <see cref="OwlClientRegistration.InitiateUserRegistration"/> - The client sends payload to the server over a secure channel. </description></item>
/// <item><description> <see cref="OwlServerRegistration.RegisterUseronServer"/> - The server uses the payload received from the client to calculate a user credential payload that is to be safely stored on the server.</description></item>
/// </list>
/// <para>
/// This class is stateful and NOT threadsafe.
/// Each instance should only be used for ONE complete Owl exchange
/// (i.e. a new <see cref="OwlServerRegistration"/> and <see cref="OwlClientRegistration"/> should be constructed for each new Owl exchange).</para>
/// </remarks>
public partial class OwlClientRegistration {
	/*
	 * Possible state for user registration.
	 */
	public const bool RegistrationNotCalled = false;

	public const bool RegistrationCalled = true;

	/// <summary>Unique identifier of this client.</summary>
	/// <remarks>The client and server in the exchange must NOT share the same id.</remarks>
	private readonly string clientId;

	/// <summary>
	/// Shared secret.  This only contains the secret between construction
	/// and the call to <see cref="OwlClientRegistration.InitiateUserRegistration"/>.
	/// </summary>
	/// <remarks>
	/// i.e. When <see cref="OwlClientRegistration.InitiateUserRegistration"/> is called, this buffer is overwritten with 0's,
	/// and the field is set to null.
	/// </remarks>
	private char[] password;

	/// <summary>Digest to use during calculations.</summary>
	private readonly IDigest digest;

	/// <summary>Source of secure random data.</summary>
	private readonly SecureRandom random;

	/// <summary>Client's user specified secret t = H(username||password) mod n</summary>
	private BigInteger t;

	private BigInteger n;

	private ECPoint g;

	/// <summary>Checks if user registration is called more than once.</summary>
	private bool registrationState;

	/// <summary>
	/// Get the status of the user registration.
	/// I.E. whether or not this server has registered a user already.
	/// See the <c>REGSITRATION_*</c> constants for possible values.
	/// </summary>
	/// <value>True if the user has been registered or false otherwise</value>
	public virtual bool RegistrationState {
		get {
			return this.registrationState;
		}
	}

	/// <summary>
	/// Convenience constructor for a new <see cref="OwlClientRegistration"/> that uses
	/// the <see cref="OwlCurves.NistP256"/> elliptic curve,
	/// a SHA-256 digest, and a default <c>SecureRandom</c> implementation.
	/// </summary>
	/// <param name="clientId">
	/// unique identifier of this client.
	///                      The server and client in the exchange must NOT share the same id.
	/// </param>
	/// <param name="password">
	/// shared secret.
	///                      A defensive copy of this array is made (and cleared once <see cref="OwlClientRegistration.InitiateUserRegistration"/> is called).
	///                      Caller should clear the input password as soon as possible.
	/// </param>
	/// <remarks>
	/// <para>
	/// After construction, the <see cref="OwlClientRegistration.RegistrationState">state</see> will be  <see cref="OwlClientRegistration.RegistrationNotCalled"/>.</para><para>Throws <c>NullPointerException</c> if any argument is null</para><para>Throws <c>IllegalArgumentException</c> if password is empty</para>
	/// </remarks>
	public OwlClientRegistration(string clientId, char[] password) : this(clientId, password, OwlCurves.NistP256) {
	}

	/// <summary>
	/// Convenience constructor for a new <see cref="OwlClientRegistration"/> that uses
	/// a SHA-256 digest and a default <c>SecureRandom</c> implementation.
	/// </summary>
	/// <param name="clientId">
	/// unique identifier of this client..
	///                      The server and client in the exchange must NOT share the same id.
	/// </param>
	/// <param name="password">
	/// shared secret.
	///                      A defensive copy of this array is made (and cleared once <see cref="OwlClientRegistration.InitiateUserRegistration"/> is called).
	///                      Caller should clear the input password as soon as possible.
	/// </param>
	/// <param name="curve">
	/// elliptic curve
	///                      See <see cref="OwlCurves"/> for standard curves.
	/// </param>
	/// <remarks>
	/// <para>
	/// After construction, the <see cref="OwlClientRegistration.RegistrationState">state</see> will be <see cref="OwlClientRegistration.RegistrationNotCalled"/>.</para><para>Throws <c>NullPointerException</c> if any argument is null</para><para>Throws <c>IllegalArgumentException</c> if password is empty</para>
	/// </remarks>
	public OwlClientRegistration(string clientId, char[] password, OwlCurve curve) : this(clientId, password, curve, Sha256Digest.NewInstance(), CryptoServicesRegistrar.SecureRandom) {
	}

	/// <summary>Construct a new <see cref="OwlClientRegistration"/>.</summary>
	/// <param name="clientId">
	/// unique identifier of this client.
	///                      The server and client in the exchange must NOT share the same id.
	/// </param>
	/// <param name="password">
	/// shared secret.
	///                      A defensive copy of this array is made (and cleared once <see cref="OwlClientRegistration.InitiateUserRegistration"/> is called).
	///                      Caller should clear the input password as soon as possible.
	/// </param>
	/// <param name="curve">
	/// elliptic curve.
	///                      See <see cref="OwlCurves"/> for standard curves
	/// </param>
	/// <param name="digest">
	/// digest to use during zero knowledge proofs and key confirmation (SHA-256 or stronger preferred)
	/// </param>
	/// <param name="random">source of secure random data for x1 and x2, and for the zero knowledge proofs</param>
	/// <remarks>
	/// <para>
	/// After construction, the <see cref="OwlClientRegistration.RegistrationState">registrationState</see> will be  <see cref="OwlClientRegistration.RegistrationNotCalled"/>.</para><para>Throws <c>NullPointerException</c> if any argument is null</para><para>Throws <c>IllegalArgumentException</c> if password is empty</para>
	/// </remarks>
	public OwlClientRegistration(string clientId, char[] password, OwlCurve curve, IDigest digest, SecureRandom random) {
		OwlUtil.ValidateNotNull(clientId, "clientId");
		OwlUtil.ValidateNotNull(password, "password");
		OwlUtil.ValidateNotNull(curve, "curve params");
		OwlUtil.ValidateNotNull(digest, "digest");
		OwlUtil.ValidateNotNull(random, "random");
		if (password.Length == 0) {
			throw new System.ArgumentException("Password must not be empty.");
		}
		this.clientId = clientId;
		/*
		 * Create a defensive copy so as to fully encapsulate the password.
		 *
		 * This array will contain the password for the lifetime of this
		 * client BEFORE {@link #initiateUserRegistration()} is called.
		 *
		 * i.e. When {@link #initiateUserRegistration()} is called, the array will be cleared
		 * in order to remove the password from memory.
		 *
		 * The caller is responsible for clearing the original password array
		 * given as input to this constructor.
		 */
		this.password = Arrays.CopyOf(password, password.Length);
		this.g = curve.G;
		this.n = curve.N;
		this.digest = digest;
		this.random = random;
		this.registrationState = RegistrationNotCalled;
	}

	/// <summary>
	/// Initiates user registration with the server. Creates the registration payload <see cref="OwlInitialRegistration"/> and sends it to the server.
	/// MUST be sent over a secure channel.
	/// </summary>
	/// <returns><see cref="OwlInitialRegistration"/></returns>
	/// <remarks>
	/// <para>
	/// Must be called prior to <see cref="OwlServerRegistration.RegisterUseronServer"/></para><para>Throws <c>IllegalStateException</c> if this function is called more than once</para>
	/// </remarks>
	public virtual OwlInitialRegistration InitiateUserRegistration() {
		if (this.registrationState) {
			throw new System.InvalidOperationException("User login registration already begun by " + clientId);
		}
		this.t = CalculateT();
		BigInteger pi = CalculatePi();
		ECPoint gt = OwlUtil.CalculateGx(g, t);
		/*
		 * Clear the password array from memory, since we don't need it anymore.
		 *
		 * Also set the field to null as a flag to indicate that the key has already been calculated.
		 */
		Arrays.Fill(password, unchecked((char)(0)));
		this.password = null;
		this.t = null;
		this.registrationState = RegistrationCalled;
		return new OwlInitialRegistration(clientId, pi, gt);
	}

	private BigInteger CalculateT() {
		try {
			// t = H(username||password). Prepend each item with its byte length (int) to set clear boundary
			return OwlUtil.CalculateT(n, Strings.ValueOf(clientId.GetBytes().Length) + clientId + Strings.ValueOf(password.Length) + Strings.New(password), digest);
		}
		catch (CryptoException e) {
			throw Exceptions.IllegalStateException(e.Message, e);
		}
	}

	private BigInteger CalculatePi() {
		try {
			return OwlUtil.CalculatePi(n, t, digest);
		}
		catch (CryptoException e) {
			throw Exceptions.IllegalStateException(e.Message, e);
		}
	}
}
