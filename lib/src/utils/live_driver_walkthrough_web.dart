import '../rust/api/client.dart';

Future<List<String>> runLiveDriverWalkthrough({
  required S3NomiSession session,
  required List<String> bootErrors,
}) async =>
    <String>[...bootErrors];
