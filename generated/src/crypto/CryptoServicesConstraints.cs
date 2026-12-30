namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

public partial interface ICryptoServicesConstraints {
	void Check(ICryptoServiceProperties service);
}

public sealed class ICryptoServicesConstraintsLambda(System.Action<ICryptoServiceProperties> body) : ICryptoServicesConstraints {
	public void Check(ICryptoServiceProperties a0) {
		body(a0);
	}
}
