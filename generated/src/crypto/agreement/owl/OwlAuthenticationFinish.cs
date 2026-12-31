namespace Org.BouncyCastle.Crypto.Agreement.Owl;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>The payload sent by the client during the third pass of an Owl exchange.</summary>
/// <remarks>
/// <para>
/// Each <see cref="OwlClient"/> creates and sends an instance
/// of this payload to the <see cref="OwlServer"/> after validating the previous payload
/// <see cref="OwlAuthenticationServerResponse"/>.
/// The payload to send should be created via
/// <see cref="OwlClient.AuthenticationFinish"/>.
/// </para><para>
/// Each <see cref="OwlClient"/> must also validate the payload
/// received from the <see cref="OwlServer"/>, which is done by the same function
/// <see cref="OwlClient.AuthenticationFinish"/>.</para>
/// </remarks>
public partial class OwlAuthenticationFinish {
	/// <summary>Client's unique Id</summary>
	private readonly string clientId;

	/// <summary>The value alpha = (x2 x pi) * [X1 + X3 + X4].</summary>
	private readonly ECPoint alpha;

	/// <summary>The zero Knowledge proof for alpha.</summary>
	/// <remarks>
	/// This is a class <see cref="ECSchnorrZkp"/> with two fields, containing {v * [G], r} for x2pi.
	/// </remarks>
	private readonly ECSchnorrZkp knowledgeProofForAlpha;

	/// <summary>The value of r = x1 - t.h mod n</summary>
	private readonly BigInteger r;

	/// <summary>Constructor of OwlAuthenticationFinish</summary>
	/// <param name="clientId">Client's identity</param>
	/// <param name="alpha">The public key alpha sent by the client in the third pass</param>
	/// <param name="knowledgeProofForAlpha">The zero-knowledge proof for the knowledge of the private key for alpha</param>
	/// <param name="r">The response r for proving the knowledge of t=H(usrname||password) mod n.</param>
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

	/// <summary>Get the client's identity (also known as username)</summary>
	/// <value>The client's identity</value>
	public virtual string ClientId {
		get {
			return clientId;
		}
	}

	/// <summary>Get the public key alpha = (x2 x pi) * [X1 + X3 + X4]. sent by the client in the third pass</summary>
	/// <value>The public key alpha</value>
	public virtual ECPoint Alpha {
		get {
			return alpha;
		}
	}

	/// <summary>
	/// Get the response r as part of the zero-knowledge proof for proving the knowledge of t, r = x1 - t.h mod n where x1 is the ephemeral private key for the public key X1 sent in the first pass of Owl
	/// </summary>
	/// <value>The response r sent by the client in the third pass</value>
	public virtual BigInteger R {
		get {
			return r;
		}
	}

	/// <summary>
	/// Get the Schnorr zero-knowledge proof for the knowledge of the private key (x2 x pi) for the public key alpha
	/// </summary>
	/// <value><see cref="ECSchnorrZkp"/></value>
	public virtual ECSchnorrZkp KnowledgeProofForAlpha {
		get {
			return knowledgeProofForAlpha;
		}
	}
}
