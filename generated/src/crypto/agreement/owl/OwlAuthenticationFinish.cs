namespace Org.BouncyCastle.Crypto.Agreement.Owl;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/*
 * The payload sent by the client during the third pass of an Owl exchange.
 * <p>
 * Each {@link OwlClient} creates and sends an instance
 * of this payload to the {@link OwlServer} after validating the previous payload
 * {@link OwlAuthenticationServerResponse}.
 * The payload to send should be created via
 * {@link OwlClient#authenticationFinish(OwlAuthenticationServerResponse)}.
 * <p>
 * Each {@link OwlClient} must also validate the payload
 * received from the {@link OwlServer}, which is done by the same function
 * {@link OwlClient#authenticationFinish(OwlAuthenticationServerResponse)}.
 */
public partial class OwlAuthenticationFinish {
	/*
	 *  Client's unique Id
	 */
	private readonly string clientId;

	/*
	 * The value alpha = (x2 x pi) * [X1 + X3 + X4].
	 */
	private readonly ECPoint alpha;

	/*
	 * The zero Knowledge proof for alpha.
	 * <p>
	 * This is a class {@link ECSchnorrZKP} with two fields, containing {v * [G], r} for x2pi.
	 * </p>
	 */
	private readonly ECSchnorrZkp knowledgeProofForAlpha;

	/*
	 * The value of r = x1 - t.h mod n
	 */
	private readonly BigInteger r;

	/*
	 * Constructor of OwlAuthenticationFinish
	 * @param clientId Client's identity
	 * @param alpha The public key alpha sent by the client in the third pass
	 * @param knowledgeProofForAlpha The zero-knowledge proof for the knowledge of the private key for alpha
	 * @param r The response r for proving the knowledge of t=H(usrname||password) mod n.
	 */
	public OwlAuthenticationFinish(string clientId, ECPoint alpha, ECSchnorrZkp knowledgeProofForAlpha, BigInteger r) {
		OwlUtil.ValidateNotNull(clientId, "clientId");
		OwlUtil.ValidateNotNull(alpha, "alpha");
		OwlUtil.ValidateNotNull(r, "r");
		OwlUtil.ValidateNotNull(knowledgeProofForAlpha, "knowledgeProofForAlpha");
		this.clientId = clientId;
		this.knowledgeProofForAlpha = knowledgeProofForAlpha;
		this.alpha = alpha;
		this.r = r;
	}

	/*
	 * Get the client's identity (also known as username)
	 * @return The client's identity
	 */
	public virtual string GetClientId() {
		return clientId;
	}

	/*
	 * Get the public key alpha = (x2 x pi) * [X1 + X3 + X4]. sent by the client in the third pass
	 * @return The public key alpha
	 */
	public virtual ECPoint GetAlpha() {
		return alpha;
	}

	/*
	 * Get the response r as part of the zero-knowledge proof for proving the knowledge of t, r = x1 - t.h mod n where x1 is the ephemeral private key for the public key X1 sent in the first pass of Owl
	 * @return The response r sent by the client in the third pass
	 */
	public virtual BigInteger GetR() {
		return r;
	}

	/*
	 * Get the Schnorr zero-knowledge proof for the knowledge of the private key (x2 x pi) for the public key alpha
	 * @return {@link ECSchnorrZKP}
	 */
	public virtual ECSchnorrZkp GetKnowledgeProofForAlpha() {
		return knowledgeProofForAlpha;
	}
}
