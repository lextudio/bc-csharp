namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>Basic interface for an SRP-6 server implementation.</summary>
public partial interface ITlsSrp6Server {
	/// <summary>Generates the server's credentials that are to be sent to the client.</summary>
	/// <returns>The server's public value to the client</returns>
	BigInteger GenerateServerCredentials();

	/// <summary>Processes the client's credentials. If valid the shared secret is generated and returned.</summary>
	/// <param name="clientA">The client's credentials</param>
	/// <returns>A shared secret BigInteger</returns>
	/// <remarks>Throws <c>IOException</c> If client's credentials are invalid</remarks>
	BigInteger CalculateSecret(BigInteger clientA);
}
