namespace Org.BouncyCastle.Crypto.Agreement.Owl;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/*
 * The payload sent by {@link OwlClientRegistration}, during the user registration phase of an Owl exchange.
 * <p>
 * The {@link OwlClientRegistration} creates and sends an instance
 * of this payload to the {@link OwlServerRegistration}.
 * The payload to send should be created via
 * {@link OwlClientRegistration#initiateUserRegistration()}.
 * <p>
 * Each {@link OwlServerRegistration} must also validate the payload
 * received from the {@link OwlClientRegistration}.
 * The received payload should be validated via
 * {@link OwlServerRegistration#registerUseronServer(OwlInitialRegistration)}.
 */
public partial class OwlInitialRegistration {
	/*
	 * Unique identifier for the client (same as username).
	 * <p>
	 * Must not be the same as the unique identifier for the server.
	 * </p>
	 */
	private readonly string clientId;

	/*
	 * The value of pi = H(t), where t = H(Username||password) mod n
	 */
	private readonly BigInteger pi;

	/*
	 * The value of T = t * [G]
	 */
	private readonly ECPoint gt;

	/*
	 * Constructor of OwlInitialRegistration
	 * @param clientId Client identity (or username)
	 * @param pi pi = H(t), where t = H(Username||password) mod(n)
	 * @param gt T = t * [G]
	 */
	public OwlInitialRegistration(string clientId, BigInteger pi, ECPoint gt) {
		OwlUtil.ValidateNotNull(clientId, "clientId");
		OwlUtil.ValidateNotNull(pi, "pi");
		OwlUtil.ValidateNotNull(gt, "gt");
		this.clientId = clientId;
		this.pi = pi;
		this.gt = gt;
	}

	/*
	 * Get the client identity (or username)
	 * @return The client identity
	 */
	public virtual string GetClientId() {
		return clientId;
	}

	/*
	 * Get pi = H(t), where t = H(Username||password) mod(n)
	 * @return pi
	 */
	public virtual BigInteger GetPi() {
		return pi;
	}

	/*
	 * Get T = t * [G]
	 * @return T
	 */
	public virtual ECPoint GetGt() {
		return gt;
	}
}
