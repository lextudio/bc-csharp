namespace Org.BouncyCastle.Crypto.Agreement.Owl;

using Org.BouncyCastle.Sharpen;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>The payload sent by the server during the second pass of an Owl exchange.</summary>
/// <remarks>
/// <para>
/// Each <see cref="OwlServer"/> creates and sends an instance
/// of this payload to the <see cref="OwlClient"/>.
/// The payload to send should be created via
/// <see cref="OwlServer.AuthenticationServerResponse"/>.
/// </para><para>
/// Each <see cref="OwlServer"/> must also validate the payload
/// received from the <see cref="OwlClient"/> which comes in the form of <see cref="OwlAuthenticationInitiate"/>.
/// The <see cref="OwlServer"/> must retrieve the <see cref="OwlFinishRegistration"/>
/// from wherever the server securely stored the initial login information.
/// The received payload should be validated via the same function (in the same call).</para>
/// </remarks>
public partial class OwlAuthenticationServerResponse {
	/// <summary>Unique identifier for the server.</summary>
	/// <remarks>Must not be the same as the unique identifier for the client (client username).</remarks>
	private readonly string serverId;

	/// <summary>The value of g^x3</summary>
	private readonly ECPoint gx3;

	/// <summary>The value of g^x4</summary>
	private readonly ECPoint gx4;

	/// <summary>The zero knowledge proof for x3.</summary>
	/// <remarks>This is a class <see cref="ECSchnorrZkp"/> with two fields, containing {g^v, r} for x3.</remarks>
	private readonly ECSchnorrZkp knowledgeProofForX3;

	/// <summary>The zero knowledge proof for x4.</summary>
	/// <remarks>This is a class <see cref="ECSchnorrZkp"/> with two fields, containing {g^v, r} for x4.</remarks>
	private readonly ECSchnorrZkp knowledgeProofForX4;

	/// <summary>The value for beta = (X1 + X2 + X3)^x4pi</summary>
	private readonly ECPoint beta;

	/// <summary>The zero knowledge proof for beta.</summary>
	/// <remarks>This is a class <see cref="ECSchnorrZkp"/> with two fields, containing {g^v, r} for x4pi.</remarks>
	private readonly ECSchnorrZkp knowledgeProofForBeta;

	/// <summary>Constructor for OwlAuthenticationServerResponse</summary>
	/// <param name="serverId">The server's identity</param>
	/// <param name="gx3">The public key X3 = x3 * [G]</param>
	/// <param name="gx4">The public key X4 = x4 * [G]</param>
	/// <param name="knowledgeProofForX3">The zero-knowledge proof for the knowledge of x3</param>
	/// <param name="knowledgeProofForX4">The zero-knowledge proof for the knowledge of x4</param>
	/// <param name="beta">The public key beta = (x4 x pi) * [X1 + X2 + X3]</param>
	/// <param name="knowledgeProofForBeta">The zero-knowledge proof for the knowledge of (x4 x pi) for beta</param>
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

	/// <summary>Get the server's identity</summary>
	/// <value>The server's identity</value>
	public virtual string ServerId {
		get {
			return serverId;
		}
	}

	/// <summary>Get the public key X3 = x3 * [G]</summary>
	/// <value>The public key X3</value>
	public virtual ECPoint Gx3 {
		get {
			return gx3;
		}
	}

	/// <summary>Get the public key X4 = x4 * [G]</summary>
	/// <value>The public key X4</value>
	public virtual ECPoint Gx4 {
		get {
			return gx4;
		}
	}

	/// <summary>Get the zero-knowledge proof for the knowledge of x3 for X3 = x3 * [G]</summary>
	/// <value><see cref="ECSchnorrZkp"/></value>
	public virtual ECSchnorrZkp KnowledgeProofForX3 {
		get {
			return knowledgeProofForX3;
		}
	}

	/// <summary>Get the zero-knowledge proof for the knowledge of x4 for X4 = x4 * [G]</summary>
	/// <value><see cref="ECSchnorrZkp"/></value>
	public virtual ECSchnorrZkp KnowledgeProofForX4 {
		get {
			return knowledgeProofForX4;
		}
	}

	/// <summary>Get the public key beta = (x4 x pi) * [X1 + X2 + X3]</summary>
	/// <value>The public key beta</value>
	public virtual ECPoint Beta {
		get {
			return beta;
		}
	}

	/// <summary>
	/// Get the zero-knowledge proof for the knowledge of (x4 x pi) for the public key beta = (x4 x pi) * [X1 + X2 + X3]
	/// </summary>
	/// <value><see cref="ECSchnorrZkp"/></value>
	public virtual ECSchnorrZkp KnowledgeProofForBeta {
		get {
			return knowledgeProofForBeta;
		}
	}
}
