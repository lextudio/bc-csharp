using NUnit.Framework;

namespace Org.BouncyCastle.Cert.Tests
{
    [TestFixture]
    public class MLKemCredentialsTest
    {
        [Test]
        public void Sample_ML_KEM_512()
        {
            CheckSampleCredentials(SampleCredentials.MlKem512, SampleCredentials.MlDsa44);
        }

        [Test]
        public void Sample_ML_KEM_768()
        {
            CheckSampleCredentials(SampleCredentials.MlKem768, SampleCredentials.MlDsa65);
        }

        [Test]
        public void Sample_ML_KEM_1024()
        {
            CheckSampleCredentials(SampleCredentials.MlKem1024, SampleCredentials.MlDsa87);
        }

        private static void CheckSampleCredentials(SampleCredentials subject, SampleCredentials issuer)
        {
            subject.Certificate.Verify(issuer.Certificate.PublicKey);
        }
    }
}
