namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using IPbeSecretKeyDecryptorBuilder = Org.BouncyCastle.Bcpg.OpenPgp.IPbeSecretKeyDecryptorBuilder;
using IPbeSecretKeyDecryptorBuilderProvider = Org.BouncyCastle.Bcpg.OpenPgp.IPbeSecretKeyDecryptorBuilderProvider;

public partial class BcPbeSecretKeyDecryptorBuilderProvider : IPbeSecretKeyDecryptorBuilderProvider {
	public virtual IPbeSecretKeyDecryptorBuilder Provide() {
		return new BcPbeSecretKeyDecryptorBuilder(new BcPgpDigestCalculatorProvider());
	}
}
