using NUnit.Framework;

namespace Org.BouncyCastle.Cert.Tests
{
    [TestFixture]
    public class SlhDsaCredentialsTest
    {
        [Test]
        public void Sample_SLH_DSA_SHA2_128S()
        {
            CheckSampleCredentials(SampleCredentials.SlhDsaSha2_128s);
        }

        private static void CheckSampleCredentials(SampleCredentials creds)
        {
            var cert = creds.Certificate;
            cert.Verify(cert.PublicKey);
        }
    }
}
