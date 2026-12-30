using System;
using System.Diagnostics;

using Org.BouncyCastle.Asn1.X500;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1.IsisMtt.X509
{
    partial class ProcurationSyntax
    {

        /// <summary>Return an <see cref="ProcurationSyntax"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="ProcurationSyntax"/>.</returns>
        public static ProcurationSyntax GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new ProcurationSyntax(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="ProcurationSyntax"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="ProcurationSyntax"/>.</returns>
        public static ProcurationSyntax GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new ProcurationSyntax(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        private static Asn1Encodable GetInstanceSigningFor(Asn1Encodable obj)
        {
            var generalName = GeneralName.GetOptional(obj);
            if (generalName != null)
                return generalName;

            var issuerSerial = IssuerSerial.GetOptional(obj);
            if (issuerSerial != null)
                return issuerSerial;

            throw new ArgumentException("Invalid object: " + Platform.GetTypeName(obj), nameof(obj));
        }

        private static Asn1Encodable GetTaggedSigningFor(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            Debug.Assert(taggedObject != null);
            Debug.Assert(declaredExplicit);

            return GetInstanceSigningFor(taggedObject.GetExplicitBaseObject());
        }
    }
}
