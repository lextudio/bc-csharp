using System;

using NUnit.Framework;

using Org.BouncyCastle.Bcpg.Sig;
using Org.BouncyCastle.Utilities.Test;

namespace Org.BouncyCastle.Bcpg.OpenPgp.Tests
{
    [TestFixture]
    public class PgpFeaturesTest
        : SimpleTest
    {
        public override void PerformTest()
        {
            Features f = new Features(true, Features.FeatureModificationDetection);
            Assert.IsTrue(f.SupportsFeature(Features.FeatureModificationDetection));
            Assert.IsTrue(f.SupportsModificationDetection);
            Assert.IsTrue(!f.SupportsFeature(Features.FeatureVersion5PublicKey));

            f = new Features(true, Features.FeatureVersion5PublicKey);
            Assert.IsTrue(!f.SupportsModificationDetection);
            Assert.IsTrue(f.SupportsFeature(Features.FeatureVersion5PublicKey));

            f = new Features(true, Features.FeatureAeadEncryptedData);
            Assert.IsTrue(f.SupportsFeature(Features.FeatureAeadEncryptedData));
            Assert.IsTrue(!f.SupportsModificationDetection);
            Assert.IsTrue(!f.SupportsFeature(Features.FeatureVersion5PublicKey));

            f = new Features(true, Features.FeatureAeadEncryptedData | Features.FeatureModificationDetection);
            Assert.IsTrue(f.SupportsFeature(Features.FeatureAeadEncryptedData));
            Assert.IsTrue(f.SupportsModificationDetection);
            Assert.IsTrue(!f.SupportsFeature(Features.FeatureVersion5PublicKey));

            f = new Features(true, Features.FeatureVersion5PublicKey | Features.FeatureModificationDetection);
            Assert.IsTrue(!f.SupportsFeature(Features.FeatureAeadEncryptedData));
            Assert.IsTrue(f.SupportsModificationDetection);
            Assert.IsTrue(f.SupportsFeature(Features.FeatureVersion5PublicKey));
        }

        public override string Name
        {
            get { return "PgpFeaturesTest"; }
        }

        [Test]
        public void TestFunction()
        {
            string resultText = Perform().ToString();

            Assert.AreEqual(Name + ": Okay", resultText);
        }
    }
}
