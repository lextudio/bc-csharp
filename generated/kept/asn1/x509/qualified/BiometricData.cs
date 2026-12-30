using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1.X509.Qualified
{
    partial class BiometricData
    {

        /// <summary>Return an <see cref="BiometricData"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="BiometricData"/>.</returns>
        public static BiometricData GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new BiometricData(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="BiometricData"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="BiometricData"/>.</returns>
        public static BiometricData GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new BiometricData(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
