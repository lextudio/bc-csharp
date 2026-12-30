namespace Org.BouncyCastle.Crypto.Agreement.Owl;

using Org.BouncyCastle.Sharpen;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/*
 * The payload sent by the server during the second pass of an Owl exchange.
 * <p>
 * Each {@link OwlServer} creates and sends an instance
 * of this payload to the {@link OwlClient}.
 * The payload to send should be created via
 * {@link OwlServer#authenticationServerResponse(OwlAuthenticationInitiate, OwlFinishRegistration)}.
 * <p>
 * Each {@link OwlServer} must also validate the payload
 * received from the {@link OwlClient} which comes in the form of {@link OwlAuthenticationInitiate}.
 * The {@link OwlServer} must retrieve the {@link OwlFinishRegistration}
 * from wherever the server securely stored the initial login information.
 * The received payload should be validated via the same function (in the same call).
 */
public partial class OwlAuthenticationServerResponse {
	/*
	 * Unique identifier for the server.
	 * <p>
	 * Must not be the same as the unique identifier for the client (client username).
	 * </p>
	 */
	private readonly string serverId;

	/*
	 * The value of g^x3
	 */
	private readonly ECPoint gx3;

	/*
	 * The value of g^x4
	 */
	private readonly ECPoint gx4;

	/*
	 * The zero knowledge proof for x3.
	 * <p>
	 * This is a class {@link ECSchnorrZKP} with two fields, containing {g^v, r} for x3.
	 * </p>
	 */
	private readonly ECSchnorrZkp knowledgeProofForX3;

	/*
	 * The zero knowledge proof for x4.
	 * <p>
	 * This is a class {@link ECSchnorrZKP} with two fields, containing {g^v, r} for x4.
	 * </p>
	 */
	private readonly ECSchnorrZkp knowledgeProofForX4;

	/*
	 * The value for beta = (X1 + X2 + X3)^x4pi
	 */
	private readonly ECPoint beta;

	/*
	 * The zero knowledge proof for beta.
	 * <p>
	 * This is a class {@link ECSchnorrZKP} with two fields, containing {g^v, r} for x4pi.
	 * </p>
	 */
	private readonly ECSchnorrZkp knowledgeProofForBeta;

	/*
	 * Constructor for OwlAuthenticationServerResponse
	 * @param serverId The server's identity
	 * @param gx3 The public key X3 = x3 * [G]
	 * @param gx4 The public key X4 = x4 * [G]
	 * @param knowledgeProofForX3 The zero-knowledge proof for the knowledge of x3
	 * @param knowledgeProofForX4 The zero-knowledge proof for the knowledge of x4
	 * @param beta The public key beta = (x4 x pi) * [X1 + X2 + X3]
	 * @param knowledgeProofForBeta The zero-knowledge proof for the knowledge of (x4 x pi) for beta
	 */
	public OwlAuthenticationServerResponse(string serverId, ECPoint gx3, ECPoint gx4, ECSchnorrZkp knowledgeProofForX3, ECSchnorrZkp knowledgeProofForX4, ECPoint beta, ECSchnorrZkp knowledgeProofForBeta) {
		OwlUtil.ValidateNotNull(serverId, "serverId");
		OwlUtil.ValidateNotNull(gx3, "gx3");
		OwlUtil.ValidateNotNull(gx4, "gx4");
		OwlUtil.ValidateNotNull(knowledgeProofForX3, "knowledgeProofForX3");
		OwlUtil.ValidateNotNull(knowledgeProofForX4, "knowledgeProofForX4");
		OwlUtil.ValidateNotNull(beta, "beta");
		OwlUtil.ValidateNotNull(knowledgeProofForBeta, "knowledgeProofForBeta");
		this.serverId = serverId;
		this.gx3 = gx3;
		this.gx4 = gx4;
		this.knowledgeProofForX3 = knowledgeProofForX3;
		this.knowledgeProofForX4 = knowledgeProofForX4;
		this.beta = beta;
		this.knowledgeProofForBeta = knowledgeProofForBeta;
	}

	/*
	 * Get the server's identity
	 * @return The server's identity
	 */
	public virtual string GetServerId() {
		return serverId;
	}

	/*
	 * Get the public key X3 = x3 * [G]
	 * @return The public key X3
	 */
	public virtual ECPoint GetGx3() {
		return gx3;
	}

	/*
	 * Get the public key X4 = x4 * [G]
	 * @return The public key X4
	 */
	public virtual ECPoint GetGx4() {
		return gx4;
	}

	/*
	 * Get the zero-knowledge proof for the knowledge of x3 for X3 = x3 * [G]
	 * @return {@link ECSchnorrZKP}
	 */
	public virtual ECSchnorrZkp GetKnowledgeProofForX3() {
		return knowledgeProofForX3;
	}

	/*
	 * Get the zero-knowledge proof for the knowledge of x4 for X4 = x4 * [G]
	 * @return {@link ECSchnorrZKP}
	 */
	public virtual ECSchnorrZkp GetKnowledgeProofForX4() {
		return knowledgeProofForX4;
	}

	/*
	 * Get the public key beta = (x4 x pi) * [X1 + X2 + X3]
	 * @return The public key beta
	 */
	public virtual ECPoint GetBeta() {
		return beta;
	}

	/*
	 * Get the zero-knowledge proof for the knowledge of (x4 x pi) for the public key beta = (x4 x pi) * [X1 + X2 + X3]
	 * @return {@link ECSchnorrZKP}
	 */
	public virtual ECSchnorrZkp GetKnowledgeProofForBeta() {
		return knowledgeProofForBeta;
	}
}
