using System;

using Org.BouncyCastle.Asn1.X500;
using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Asn1.X509.SigI
{
    partial class PersonalData
    {

        /// <summary>Return an <see cref="PersonalData"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PersonalData"/>.</returns>
        public static PersonalData GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PersonalData(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="PersonalData"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PersonalData"/>.</returns>
        public static PersonalData GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PersonalData(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
