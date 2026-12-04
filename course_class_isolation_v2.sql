-- ProMed Hub V3: pisahkan salinan mata kuliah per kelas.
-- Revisi berdasarkan pemeriksaan langsung database produksi kuis-database.
--
-- PRASYARAT WAJIB:
-- 1. Bookmark Time Travel database produksi sudah dibuat.
-- 2. Tabel pm_courses dan pm_class_content sudah tersedia.
-- 3. Kolom course_id tersedia pada pm_materials, pm_quizzes,
--    pm_assignments, dan pm_templates.
-- 4. Cocokkan ulang ID mata kuliah 1-10 sebelum menjalankan.
--
-- DATA YANG SUDAH DIKONFIRMASI:
-- - pm_courses ID 1-9: 9 mata kuliah aktif semester 1.
-- - pm_courses ID 10: "kkkk", semester 1, status inactive.
-- - Tugas #4 dan #5 sudah dipetakan ke 25 A.
-- - Tugas #8 sudah dipetakan ke 26 A.
-- - Materi #4 dan kuis #2 memakai course_id=1.
-- - Template #2 dan #5 memakai course_id=2.
--
-- KEPUTUSAN MIGRASI:
-- - Mata kuliah aktif ID 1-9 menjadi salinan dasar kelas 26 A.
-- - Salinan baru ID 1-9 dibuat untuk kelas 26 B, 25 A, dan 25 B.
-- - Mata kuliah nonaktif ID 10 tetap nonaktif, dipertahankan hanya di 26 A,
--   dan TIDAK disalin ke tiga kelas lainnya.
-- - Materi/kuis/template lama yang tertaut ke mata kuliah ID 1 atau 2
--   dipetakan ke 26 A agar tidak tetap terbuka untuk semua kelas.
-- - Pemetaan tugas #4/#5 (25 A), tugas #8 (26 A), dan pemetaan lain yang
--   sudah ada tidak ditimpa.
-- - Pengumuman yang belum dipetakan tidak diubah; sesuai sistem saat ini,
--   konten tanpa pemetaan tetap dianggap konten bersama.
-- - Tidak ada konten atau file yang dihapus maupun digandakan.
--
-- IDEMPOTENSI / PEMULIHAN:
-- - Script ini dapat dijalankan ulang setelah seluruh langkah selesai.
-- - Setiap salinan baru memakai status sementara yang disembunyikan dari
--   daftar status active/inactive sampai pemetaan kelasnya tersimpan.
-- - Bila proses berhenti di tengah, jalankan ulang file yang sama;
--   status sementara akan dipetakan lalu dipulihkan.
-- - Jangan mengubah status sementara secara manual saat migrasi berjalan.

-- STEP 1: Tetapkan data mata kuliah lama ID 1-10 sebagai salinan 26 A.
-- ID 10 tetap inactive. ID 1-9 akan menjadi dasar salinan ke kelas lain.
INSERT OR IGNORE INTO pm_class_content
  (content_type, content_id, class_name, created_at)
SELECT
  'course', c.id, '26 A', CURRENT_TIMESTAMP
FROM pm_courses AS c
WHERE c.id IN (1,2,3,4,5,6,7,8,9,10)
  AND NOT EXISTS (
    SELECT 1
    FROM pm_class_content AS cc
    WHERE cc.content_type = 'course'
      AND cc.content_id = c.id
  );

-- STEP 2: Petakan konten lama yang memiliki course_id mengikuti salinan
-- mata kuliah asal di 26 A. INSERT OR IGNORE mempertahankan pemetaan lama.
INSERT OR IGNORE INTO pm_class_content
  (content_type, content_id, class_name, created_at)
SELECT 'material', m.id, '26 A', CURRENT_TIMESTAMP
FROM pm_materials AS m
WHERE m.course_id IN (1,2,3,4,5,6,7,8,9,10)
  AND NOT EXISTS (
    SELECT 1 FROM pm_class_content AS cc
    WHERE cc.content_type='material' AND cc.content_id=m.id
  );

INSERT OR IGNORE INTO pm_class_content
  (content_type, content_id, class_name, created_at)
SELECT 'quiz', q.id, '26 A', CURRENT_TIMESTAMP
FROM pm_quizzes AS q
WHERE q.course_id IN (1,2,3,4,5,6,7,8,9,10)
  AND NOT EXISTS (
    SELECT 1 FROM pm_class_content AS cc
    WHERE cc.content_type='quiz' AND cc.content_id=q.id
  );

INSERT OR IGNORE INTO pm_class_content
  (content_type, content_id, class_name, created_at)
SELECT 'assignment', a.id, '26 A', CURRENT_TIMESTAMP
FROM pm_assignments AS a
WHERE a.course_id IN (1,2,3,4,5,6,7,8,9,10)
  AND NOT EXISTS (
    SELECT 1 FROM pm_class_content AS cc
    WHERE cc.content_type='assignment' AND cc.content_id=a.id
  );

INSERT OR IGNORE INTO pm_class_content
  (content_type, content_id, class_name, created_at)
SELECT 'template', t.id, '26 A', CURRENT_TIMESTAMP
FROM pm_templates AS t
WHERE t.course_id IN (1,2,3,4,5,6,7,8,9,10)
  AND NOT EXISTS (
    SELECT 1 FROM pm_class_content AS cc
    WHERE cc.content_type='template' AND cc.content_id=t.id
  );

-- STEP 3: Salin 9 mata kuliah AKTIF ke kelas 26 B, 25 A, dan 25 B.
-- ID sumber dibatasi 1-9 agar menjalankan ulang migrasi di masa depan tidak
-- ikut menggandakan mata kuliah baru yang ditambahkan Admin Kelas 26 A.

-- 3A. Buat salinan sementara untuk 26 B.
INSERT INTO pm_courses
  (name, semester, lecturer, description, status, created_at)
SELECT
  source.name, source.semester, source.lecturer, source.description,
  '__PROMED_COPY_26B__' || source.status, source.created_at
FROM pm_courses AS source
JOIN pm_class_content AS source_scope
  ON source_scope.content_type='course'
 AND source_scope.content_id=source.id
 AND source_scope.class_name='26 A'
WHERE source.id IN (1,2,3,4,5,6,7,8,9)
  AND source.status='active'
  AND NOT EXISTS (
    SELECT 1 FROM pm_courses AS target
    JOIN pm_class_content AS target_scope
      ON target_scope.content_type='course'
     AND target_scope.content_id=target.id
     AND target_scope.class_name='26 B'
    WHERE lower(target.name)=lower(source.name)
      AND target.semester=source.semester
  )
  AND NOT EXISTS (
    SELECT 1 FROM pm_courses AS pending
    WHERE lower(pending.name)=lower(source.name)
      AND pending.semester=source.semester
      AND substr(pending.status,1,length('__PROMED_COPY_26B__'))='__PROMED_COPY_26B__'
  );

-- 3B. Kaitkan salinan sementara ke 26 B.
INSERT OR IGNORE INTO pm_class_content
  (content_type, content_id, class_name, created_at)
SELECT 'course', id, '26 B', CURRENT_TIMESTAMP
FROM pm_courses
WHERE substr(status,1,length('__PROMED_COPY_26B__'))='__PROMED_COPY_26B__';

-- 3C. Pulihkan status asli (active).
UPDATE pm_courses
SET status=substr(status,length('__PROMED_COPY_26B__')+1)
WHERE substr(status,1,length('__PROMED_COPY_26B__'))='__PROMED_COPY_26B__';

-- 4A. Buat salinan sementara untuk 25 A.
INSERT INTO pm_courses
  (name, semester, lecturer, description, status, created_at)
SELECT
  source.name, source.semester, source.lecturer, source.description,
  '__PROMED_COPY_25A__' || source.status, source.created_at
FROM pm_courses AS source
JOIN pm_class_content AS source_scope
  ON source_scope.content_type='course'
 AND source_scope.content_id=source.id
 AND source_scope.class_name='26 A'
WHERE source.id IN (1,2,3,4,5,6,7,8,9)
  AND source.status='active'
  AND NOT EXISTS (
    SELECT 1 FROM pm_courses AS target
    JOIN pm_class_content AS target_scope
      ON target_scope.content_type='course'
     AND target_scope.content_id=target.id
     AND target_scope.class_name='25 A'
    WHERE lower(target.name)=lower(source.name)
      AND target.semester=source.semester
  )
  AND NOT EXISTS (
    SELECT 1 FROM pm_courses AS pending
    WHERE lower(pending.name)=lower(source.name)
      AND pending.semester=source.semester
      AND substr(pending.status,1,length('__PROMED_COPY_25A__'))='__PROMED_COPY_25A__'
  );

-- 4B. Kaitkan salinan sementara ke 25 A.
INSERT OR IGNORE INTO pm_class_content
  (content_type, content_id, class_name, created_at)
SELECT 'course', id, '25 A', CURRENT_TIMESTAMP
FROM pm_courses
WHERE substr(status,1,length('__PROMED_COPY_25A__'))='__PROMED_COPY_25A__';

-- 4C. Pulihkan status asli (active).
UPDATE pm_courses
SET status=substr(status,length('__PROMED_COPY_25A__')+1)
WHERE substr(status,1,length('__PROMED_COPY_25A__'))='__PROMED_COPY_25A__';

-- 5A. Buat salinan sementara untuk 25 B.
INSERT INTO pm_courses
  (name, semester, lecturer, description, status, created_at)
SELECT
  source.name, source.semester, source.lecturer, source.description,
  '__PROMED_COPY_25B__' || source.status, source.created_at
FROM pm_courses AS source
JOIN pm_class_content AS source_scope
  ON source_scope.content_type='course'
 AND source_scope.content_id=source.id
 AND source_scope.class_name='26 A'
WHERE source.id IN (1,2,3,4,5,6,7,8,9)
  AND source.status='active'
  AND NOT EXISTS (
    SELECT 1 FROM pm_courses AS target
    JOIN pm_class_content AS target_scope
      ON target_scope.content_type='course'
     AND target_scope.content_id=target.id
     AND target_scope.class_name='25 B'
    WHERE lower(target.name)=lower(source.name)
      AND target.semester=source.semester
  )
  AND NOT EXISTS (
    SELECT 1 FROM pm_courses AS pending
    WHERE lower(pending.name)=lower(source.name)
      AND pending.semester=source.semester
      AND substr(pending.status,1,length('__PROMED_COPY_25B__'))='__PROMED_COPY_25B__'
  );

-- 5B. Kaitkan salinan sementara ke 25 B.
INSERT OR IGNORE INTO pm_class_content
  (content_type, content_id, class_name, created_at)
SELECT 'course', id, '25 B', CURRENT_TIMESTAMP
FROM pm_courses
WHERE substr(status,1,length('__PROMED_COPY_25B__'))='__PROMED_COPY_25B__';

-- 5C. Pulihkan status asli (active).
UPDATE pm_courses
SET status=substr(status,length('__PROMED_COPY_25B__')+1)
WHERE substr(status,1,length('__PROMED_COPY_25B__'))='__PROMED_COPY_25B__';

-- VERIFIKASI SETELAH MIGRASI (jalankan terpisah di D1 Console):
-- 1. Hasil yang diharapkan:
--    26 A: total 10, aktif 9, nonaktif 1
--    26 B: total 9, aktif 9, nonaktif 0
--    25 A: total 9, aktif 9, nonaktif 0
--    25 B: total 9, aktif 9, nonaktif 0
-- SELECT cc.class_name, COUNT(*) AS total_courses,
--        SUM(CASE WHEN c.status='active' THEN 1 ELSE 0 END) AS active_courses,
--        SUM(CASE WHEN c.status='inactive' THEN 1 ELSE 0 END) AS inactive_courses
-- FROM pm_class_content cc
-- JOIN pm_courses c ON c.id=cc.content_id
-- WHERE cc.content_type='course'
-- GROUP BY cc.class_name ORDER BY cc.class_name;
--
-- 2. Hasil yang diharapkan: 0 mata kuliah tidak terpetakan.
-- SELECT COUNT(*) AS unmapped_courses
-- FROM pm_courses c
-- WHERE NOT EXISTS (
--   SELECT 1 FROM pm_class_content cc
--   WHERE cc.content_type='course' AND cc.content_id=c.id
-- );
