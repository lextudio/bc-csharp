namespace Org.BouncyCastle.Crypto.Constraints;

using Org.BouncyCastle.Sharpen;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using ICryptoServiceProperties = Org.BouncyCastle.Crypto.ICryptoServiceProperties;

public partial class DefaultServiceProperties : ICryptoServiceProperties {
	private readonly string algorithm;

	private readonly int bitsOfSecurity;

	private readonly object @params;

	private readonly CryptoServicePurpose purpose;

	public DefaultServiceProperties(string algorithm, int bitsOfSecurity) : this(algorithm, bitsOfSecurity, null, CryptoServicePurpose.ANY) {
	}

	public DefaultServiceProperties(string algorithm, int bitsOfSecurity, object @params) : this(algorithm, bitsOfSecurity, @params, CryptoServicePurpose.ANY) {
	}

	public DefaultServiceProperties(string algorithm, int bitsOfSecurity, object @params, CryptoServicePurpose purpose) {
		this.algorithm = algorithm;
		this.bitsOfSecurity = bitsOfSecurity;
		this.@params = @params;
		if (@params is CryptoServicePurpose) {
			throw new System.ArgumentException("params should not be CryptoServicePurpose");
		}
		this.purpose = purpose;
	}

	public virtual int BitsOfSecurity() {
		return bitsOfSecurity;
	}

	public virtual string GetServiceName() {
		return algorithm;
	}

	public virtual CryptoServicePurpose GetPurpose() {
		return purpose;
	}

	public virtual object GetParams() {
		return @params;
	}
}
