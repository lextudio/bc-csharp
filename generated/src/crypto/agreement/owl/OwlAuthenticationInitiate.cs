namespace Org.BouncyCastle.Crypto.Agreement.Owl;

using Org.BouncyCastle.Sharpen;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>The payload sent by the client in the first pass of an Owl exchange.</summary>
/// <remarks>
/// Each <see cref="OwlClient"/> creates and sends an instance
/// of this payload to the <see cref="OwlServer"/>.
/// The payload to send should be created via
/// <see cref="OwlClient.AuthenticationInitiate"/>.
/// </remarks>
public partial class OwlAuthenticationInitiate {
	/// <summary>Unique identifier for the client (this is the username)</summary>
	/// <remarks>ClientId must not be the same as the server unique identifier,</remarks>
	private readonly string clientId;

	/// <summary>The value of g^x1</summary>
	private readonly ECPoint gx1;

	/// <summary>The value of g^x2</summary>
	private readonly ECPoint gx2;

	/// <summary>The zero knowledge proof for x1.</summary>
	/// <remarks>This is a class <see cref="ECSchnorrZkp"/> with two fields, containing {g^v, r} for x1.</remarks>
	private readonly ECSchnorrZkp knowledgeProofForX1;

	/// <summary>The zero knowledge proof for x2.</summary>
	/// <remarks>This is a class <see cref="ECSchnorrZkp"/> with two fields, containing {g^v, r} for x2.</remarks>
	private readonly ECSchnorrZkp knowledgeProofForX2;

	/// <summary>Constructor of OwlAuthenticationInitiate</summary>
	/// <param name="clientId">the client's identity (or username)</param>
	/// <param name="gx1">The public key X1 = x1 * [G]</param>
	/// <param name="gx2">The public key X2 = x2 * [G]</param>
	/// <param name="knowledgeProofForX1">The zero-knowledge proof for proving the knowledge of x1</param>
	/// <param name="knowledgeProofForX2">The zero-knowledge proof for proving the knowledge of x2</param>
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

	/// <summary>Get the client's identity (or username)</summary>
	/// <value>The client's identity</value>
	public virtual string ClientId {
		get {
			return clientId;
		}
	}

	/// <summary>Get the client's public key X1 = x1 * [G] in the first pass of Owl</summary>
	/// <value>The client's public key X1</value>
	public virtual ECPoint Gx1 {
		get {
			return gx1;
		}
	}

	/// <summary>Get the client's public key X2 = x2 * [G] in the first pass of Owl</summary>
	/// <value>The client's public key X2</value>
	public virtual ECPoint Gx2 {
		get {
			return gx2;
		}
	}

	/// <summary>Get the zero-knowledge proof for the knowledge of x1</summary>
	/// <value><see cref="ECSchnorrZkp"/></value>
	public virtual ECSchnorrZkp KnowledgeProofForX1 {
		get {
			return knowledgeProofForX1;
		}
	}

	/// <summary>Get the zero-knowledge proof for the knowledge of x2</summary>
	/// <value><see cref="ECSchnorrZkp"/></value>
	public virtual ECSchnorrZkp KnowledgeProofForX2 {
		get {
			return knowledgeProofForX2;
		}
	}
}
