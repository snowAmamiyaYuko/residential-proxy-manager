const prefectures: Record<string, string> = {
  hokkaido: '北海道',
  aomori: '青森县',
  iwate: '岩手县',
  miyagi: '宫城县',
  akita: '秋田县',
  yamagata: '山形县',
  fukushima: '福岛县',
  ibaraki: '茨城县',
  tochigi: '栃木县',
  gunma: '群马县',
  saitama: '埼玉县',
  chiba: '千叶县',
  tokyo: '东京都',
  kanagawa: '神奈川县',
  niigata: '新潟县',
  toyama: '富山县',
  ishikawa: '石川县',
  fukui: '福井县',
  yamanashi: '山梨县',
  nagano: '长野县',
  gifu: '岐阜县',
  shizuoka: '静冈县',
  aichi: '爱知县',
  mie: '三重县',
  shiga: '滋贺县',
  kyoto: '京都府',
  osaka: '大阪府',
  hyogo: '兵库县',
  nara: '奈良县',
  wakayama: '和歌山县',
  tottori: '鸟取县',
  shimane: '岛根县',
  okayama: '冈山县',
  hiroshima: '广岛县',
  yamaguchi: '山口县',
  tokushima: '德岛县',
  kagawa: '香川县',
  ehime: '爱媛县',
  kochi: '高知县',
  fukuoka: '福冈县',
  saga: '佐贺县',
  nagasaki: '长崎县',
  kumamoto: '熊本县',
  oita: '大分县',
  miyazaki: '宫崎县',
  kagoshima: '鹿儿岛县',
  okinawa: '冲绳县',
}

// Geolocation providers use "City" for Tokyo wards as well as municipalities.
const districts: Record<string, Record<string, string>> = {
  tokyo: {
    ome: '青梅市',
    chofu: '调布市',
    koganei: '小金井市',
    minato: '港区',
    ota: '大田区',
    shinjuku: '新宿区',
    shinagawa: '品川区',
    shibuya: '涩谷区',
    chiyoda: '千代田区',
    mejiro: '目白',
    mizue: '瑞江',
    setagaya: '世田谷区',
    toshima: '丰岛区',
    nakano: '中野区',
    hachioji: '八王子市',
    adachi: '足立区',
    arakawa: '荒川区',
    bunkyo: '文京区',
    chuo: '中央区',
    edogawa: '江户川区',
    fuchu: '府中市',
    itabashi: '板桥区',
    katsushika: '葛饰区',
    kita: '北区',
    koto: '江东区',
    machida: '町田市',
    meguro: '目黑区',
    mitaka: '三鹰市',
    musashino: '武藏野市',
    nerima: '练马区',
    suginami: '杉并区',
    sumida: '墨田区',
    tachikawa: '立川市',
    taito: '台东区',
  },
  osaka: {
    osaka: '大阪市',
    higashiosaka: '东大阪市',
    matsubara: '松原市',
    minoh: '箕面市',
    sakai: '堺市',
    suita: '吹田市',
    takatsuki: '高槻市',
    toyonaka: '丰中市',
  },
  kanagawa: {
    fujisawa: '藤泽市',
    kawasaki: '川崎市',
    sagamihara: '相模原市',
    yokohama: '横滨市',
    yokosuka: '横须贺市',
  },
  hokkaido: { sapporo: '札幌市', hakodate: '函馆市' },
  miyagi: { sendai: '仙台市' },
  fukushima: { aizuwakamatsu: '会津若松市' },
  gunma: {
    maebashi: '前桥市',
    ota: '太田市',
    takasaki: '高崎市',
    tatsuiwa: '立岩',
  },
  ibaraki: {
    ishioka: '石冈市',
    mito: '水户市',
    moriya: '守谷市',
    tsukuba: '筑波市',
  },
  tochigi: { utsunomiya: '宇都宫市' },
  chiba: {
    chiba: '千叶市',
    funabashi: '船桥市',
    ichikawa: '市川市',
    kashiwa: '柏市',
    matsudo: '松户市',
    narashino: '习志野市',
  },
  saitama: {
    kawaguchi: '川口市',
    koshigaya: '越谷市',
    saitama: '埼玉市',
  },
  aichi: {
    nagoya: '名古屋市',
    kasugai: '春日井市',
    obu: '大府市',
    okazaki: '冈崎市',
    tokai: '东海市',
    toyohashi: '丰桥市',
    toyokawa: '丰川市',
    toyota: '丰田市',
  },
  fukuoka: { fukuoka: '福冈市', kitakyushu: '北九州市', kurume: '久留米市' },
  ishikawa: { kanazawa: '金泽市', tsubata: '津幡町' },
  kyoto: { kyoto: '京都市' },
  nara: { nara: '奈良市' },
  kochi: { kochi: '高知市' },
  mie: { iga: '伊贺市', kuwana: '桑名市', yokkaichi: '四日市市' },
  niigata: { nagaoka: '长冈市', shibata: '新发田市', niigata: '新潟市' },
  shiga: { otsu: '大津市', youkaichi: '八日市' },
  shizuoka: {
    shizuoka: '静冈市',
    fukuroi: '袋井市',
    gotemba: '御殿场市',
    hamamatsu: '滨松市',
  },
  hyogo: {
    amagasaki: '尼崎市',
    himeji: '姬路市',
    kobe: '神户市',
    nishinomiya: '西宫市',
  },
  okinawa: { naha: '那霸市' },
}

const prefectureKeyByZh = new Map<string, string>()
for (const [key, zh] of Object.entries(prefectures)) {
  prefectureKeyByZh.set(zh, key)
  const stem = zh.replace(/[都府县]$/u, '')
  if (stem && stem !== zh) prefectureKeyByZh.set(stem, key)
}

const isCjkOnly = (value: string) => /^[\u3400-\u9fff]+$/u.test(value)

const normalize = (value: string) =>
  value
    .normalize('NFKD')
    .toLowerCase()
    .replace(/\p{M}/gu, '')
    .replace(/[\s-]+(?:city|shi|ku|prefecture|ken|fu|to)$/, '')
    .replace(/[\s-]/g, '')

function resolvePrefectureKey(region: string) {
  const normalized = normalize(region)
  if (Object.hasOwn(prefectures, normalized)) return normalized
  return prefectureKeyByZh.get(region.trim())
}

export function lineLocation(
  country: string,
  regionName: string,
  city: string,
) {
  const region = regionName.trim()
  const locality = city.trim()
  const key = resolvePrefectureKey(region)
  if (country.toUpperCase() === 'JP' && key) {
    const area = prefectures[key]
    const areaStem = area.replace(/[都府县]$/u, '')
    const town = normalize(locality)
    const names = districts[key]
    if (names && Object.hasOwn(names, town)) return area + names[town]
    if (
      !locality ||
      town === key ||
      locality === area ||
      locality === areaStem
    ) {
      return area
    }
    if (locality.startsWith(area)) return locality
    return area + (isCjkOnly(locality) ? '' : ' · ') + locality
  }
  if (region && locality) {
    if (region === locality) return region
    if (locality.startsWith(region)) return locality
    if (isCjkOnly(region) && isCjkOnly(locality)) return region + locality
  }
  return (
    [...new Set([region, locality].filter(Boolean))].join(' · ') ||
    country ||
    '—'
  )
}

export const timeOf = (stamp: string | number | undefined) => {
  if (!stamp) return '—'
  const date = new Date(stamp)
  return Number.isFinite(date.valueOf()) ? date.toLocaleString() : '—'
}

export function hopName(name: string, location?: string) {
  if (location && location !== '—') return location
  const region = name.startsWith('OVPN ')
    ? name.split(' | ').find((value) => value.startsWith('JP '))
    : undefined
  return region ? lineLocation('JP', region.slice(3), '') : name
}
