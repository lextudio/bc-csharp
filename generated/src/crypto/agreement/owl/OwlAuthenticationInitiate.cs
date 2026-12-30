namespace Org.BouncyCastle.Crypto.Agreement.Owl;

using Org.BouncyCastle.Sharpen;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/*
 * The payload sent by the client in the first pass of an Owl exchange.
 * <p>
 * Each {@link OwlClient} creates and sends an instance
 * of this payload to the {@link OwlServer}.
 * The payload to send should be created via
 * {@link OwlClient#authenticationInitiate()}.
 */
public partial class OwlAuthenticationInitiate {
	/*
	 * Unique identifier for the client (this is the username)
	 * <p>
	 * ClientId must not be the same as the server unique identifier,
	 * </p>
	 */
	private readonly string clientId;

	/*
	 * The value of g^x1
	 */
	private readonly ECPoint gx1;

	/*
	 * The value of g^x2
	 */
	private readonly ECPoint gx2;

	/*
	 * The zero knowledge proof for x1.
	 * <p>
	 * This is a class {@link ECSchnorrZKP} with two fields, containing {g^v, r} for x1.
	 * </p>
	 */
	private readonly ECSchnorrZkp knowledgeProofForX1;

	/*
	 * The zero knowledge proof for x2.
	 * <p>
	 * This is a class {@link ECSchnorrZKP} with two fields, containing {g^v, r} for x2.
	 * </p>
	 */
	private readonly ECSchnorrZkp knowledgeProofForX2;

	/*
	 * Constructor of OwlAuthenticationInitiate
	 * @param clientId the client's identity (or username)
	 * @param gx1 The public key X1 = x1 * [G]
	 * @param gx2 The public key X2 = x2 * [G]
	 * @param knowledgeProofForX1 The zero-knowledge proof for proving the knowledge of x1
	 * @param knowledgeProofForX2 The zero-knowledge proof for proving the knowledge of x2
	 */
	public OwlAuthenticationInitiate(string clientId, ECPoint gx1, ECPoint gx2, ECSchnorrZkp knowledgeProofForX1, ECSchnorrZkp knowledgeProofForX2) {
		OwlUtil.ValidateNotNull(clientId, "clientId");
		OwlUtil.ValidateNotNull(gx1, "gx1");
		OwlUtil.ValidateNotNull(gx2, "gx2");
		OwlUtil.ValidateNotNull(knowledgeProofForX1, "knowledgeProofForX1");
		OwlUtil.ValidateNotNull(knowledgeProofForX2, "knowledgeProofForX2");
		this.clientId = clientId;
		this.gx1 = gx1;
		this.gx2 = gx2;
		this.knowledgeProofForX1 = knowledgeProofForX1;
		this.knowledgeProofForX2 = knowledgeProofForX2;
	}

	/*
	 * Get the client's identity (or username)
	 * @return The client's identity
	 */
	public virtual string GetClientId() {
		return clientId;
	}

	/*
	 * Get the client's public key X1 = x1 * [G] in the first pass of Owl
	 * @return The client's public key X1
	 */
	public virtual ECPoint GetGx1() {
		return gx1;
	}

	/*
	 * Get the client's public key X2 = x2 * [G] in the first pass of Owl
	 * @return The client's public key X2
	 */
	public virtual ECPoint GetGx2() {
		return gx2;
	}

	/*
	 * Get the zero-knowledge proof for the knowledge of x1
	 * @return {@link ECSchnorrZKP}
	 */
	public virtual ECSchnorrZkp GetKnowledgeProofForX1() {
		return knowledgeProofForX1;
	}

	/*
	 * Get the zero-knowledge proof for the knowledge of x2
	 * @return {@link ECSchnorrZKP}
	 */
	public virtual ECSchnorrZkp GetKnowledgeProofForX2() {
		return knowledgeProofForX2;
	}
}
