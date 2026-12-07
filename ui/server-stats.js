(() => {
  const page = document.querySelector('[data-server-stats]');
  if (!page) return;

  const status = page.querySelector('[data-stats-status]');
  const timeLabel = page.querySelector('[data-stats-time]');
  const diskSelect = page.querySelector('[data-stats-disk]');
  const interfaceSelect = page.querySelector('[data-stats-interface]');
  const interfaceName = page.querySelector('[data-stats-interface-name]');
  const numbers = new Intl.NumberFormat('ru', { maximumFractionDigits: 1 });
  const timestamp = new Intl.DateTimeFormat('ru', { dateStyle: 'medium', timeStyle: 'short' });
  const clock = new Intl.DateTimeFormat('ru', { hour: '2-digit', minute: '2-digit' });
  const date = new Intl.DateTimeFormat('ru', { day: 'numeric', month: 'short' });
  const diskNames = { sites: 'Диск с сайтами', system: 'Системный диск' };
  const percent = value => String(Math.round(value)) + '%';
  const gib = value => numbers.format(value / 2 ** 30) + ' ГиБ';
  const rate = value => value >= 2 ** 20
    ? numbers.format(value / 2 ** 20) + ' МиБ/с'
    : numbers.format(value / 1024) + ' КиБ/с';
  const networkRate = value => numbers.format(value) + ' Мбит/с';
  const charts = {
    cpu: { series: [['cpu', 'Загрузка']], format: percent, limit: 100 },
    memory: { series: [['memory', 'Используется']], format: percent, limit: 100 },
    diskUsed: { series: [['diskUsed', 'Занято']], format: percent, limit: 100 },
    diskIO: { series: [['diskRead', 'Чтение'], ['diskWrite', 'Запись']], format: rate },
    network: { series: [['rx', 'Приём'], ['tx', 'Передача']], format: networkRate },
  };

  let controller;
  let requestedDisk = '';
  let requestedInterface = '';

  function put(key, value) {
    page.querySelector('[data-stats-value="' + key + '"]').textContent = value ?? 'Недоступно';
  }

  function replaceOptions(select, values, active, labels = {}) {
    const options = values.map(value => new Option(labels[value] ?? value, value));
    select.replaceChildren(...options);
    select.value = active;
    select.parentElement.hidden = values.length < 2;
  }

  function svgNode(name, attributes = {}, text = '') {
    const node = document.createElementNS('http://www.w3.org/2000/svg', name);
    for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, value);
    if (text) node.textContent = text;
    return node;
  }

  function chartController(figure) {
    const plot = figure.querySelector('[data-plot]');
    const settings = charts[figure.dataset.chart];
    const reading = document.createElement('p');
    reading.className = 'stats-reading muted';
    reading.id = 'stats-reading-' + figure.dataset.chart;
    figure.append(reading);
    plot.setAttribute('role', 'group');
    plot.setAttribute('aria-label', figure.querySelector('figcaption').textContent);
    plot.setAttribute('aria-describedby', reading.id);
    let pickPoint;

    plot.addEventListener('keydown', event => {
      if (!pickPoint || !['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
      event.preventDefault();
      pickPoint(event.key);
    });
    plot.addEventListener('pointermove', event => pickPoint?.(event));

    return function draw(points, period) {
      const hasData = points.some(point => settings.series.some(([key]) => point.values?.[key] != null));
      if (!hasData) {
        pickPoint = undefined;
        plot.removeAttribute('tabindex');
        const empty = document.createElement('p');
        empty.className = 'stats-plot-empty';
        empty.textContent = 'Нет замеров за этот период';
        plot.replaceChildren(empty);
        reading.textContent = '';
        return;
      }

      const width = 480, height = 152;
      const left = 90, right = 465, top = 14, bottom = 123;
      const svg = svgNode('svg', { viewBox: '0 0 480 152', 'aria-hidden': 'true' });
      const maximum = Math.max(settings.limit ?? 0, ...points.flatMap(point =>
        settings.series.map(([key]) => point.values?.[key] ?? 0)), settings.limit ? 0 : 1);
      const x = index => left + index / (points.length - 1) * (right - left);
      const y = value => bottom - value / maximum * (bottom - top);
      for (const value of [maximum, maximum / 2, 0]) {
        const row = y(value);
        svg.append(svgNode('line', { x1: left, x2: right, y1: row, y2: row, class: 'stats-gridline' }));
        svg.append(svgNode('text', { x: left - 7, y: row + 4, 'text-anchor': 'end' }, settings.format(value)));
      }
      const tickFormat = period === '7d' ? date : clock;
      for (const index of [0, Math.floor((points.length - 1) / 2), points.length - 1]) {
        const anchor = index === 0 ? 'start' : index === points.length - 1 ? 'end' : 'middle';
        svg.append(svgNode('text', { x: x(index), y: height - 7, 'text-anchor': anchor },
          tickFormat.format(points[index].at * 1000)));
      }

      for (const [seriesIndex, [key]] of settings.series.entries()) {
        const color = seriesIndex === 0 ? 'stats-series-first' : 'stats-series-second';
        let path = '', nextCommand = 'M';
        points.forEach((point, index) => {
          const value = point.values?.[key];
          if (value == null) {
            nextCommand = 'M';
            return;
          }
          if (nextCommand === 'M') {
            svg.append(svgNode('circle', { cx: x(index), cy: y(value), r: 2, class: 'stats-dot ' + color }));
          }
          path += nextCommand + x(index) + ' ' + y(value);
          nextCommand = 'L';
        });
        svg.append(svgNode('path', { d: path, class: 'stats-line ' + color }));
      }
      const cursor = svgNode('line', { y1: top, y2: bottom, class: 'stats-cursor' });
      svg.append(cursor);
      plot.replaceChildren(svg);
      plot.tabIndex = 0;

      let index = points.findLastIndex(point => settings.series.some(([key]) => point.values?.[key] != null));
      function showReading() {
        const point = points[index];
        const values = settings.series.map(([key, label]) => {
          const value = point.values?.[key];
          return label + ' ' + (value == null ? '—' : settings.format(value));
        });
        reading.textContent = [timestamp.format(point.at * 1000), ...values].join(' · ');
        cursor.setAttribute('x1', x(index));
        cursor.setAttribute('x2', x(index));
      }
      pickPoint = input => {
        if (typeof input === 'string') {
          if (input === 'Home') index = 0;
          else if (input === 'End') index = points.length - 1;
          else index += input === 'ArrowLeft' ? -1 : 1;
        } else {
          const bounds = svg.getBoundingClientRect();
          const scale = Math.min(bounds.width / width, bounds.height / height);
          const origin = bounds.left + (bounds.width - width * scale) / 2;
          const relative = (input.clientX - origin) / scale;
          index = Math.round((relative - left) / (right - left) * (points.length - 1));
        }
        index = Math.min(points.length - 1, Math.max(0, index));
        showReading();
      };
      showReading();
    };
  }

  const drawCharts = [...page.querySelectorAll('[data-chart]')].map(chartController);

  function render(report, period) {
    const { latest, disk, interface: nic } = report;
    replaceOptions(diskSelect, report.disks, disk, diskNames);
    replaceOptions(interfaceSelect, report.interfaces, nic);
    interfaceName.textContent = report.interfaces.length === 1 ? nic : '';
    interfaceName.hidden = report.interfaces.length !== 1;

    const stale = latest && Date.now() - latest.At * 1000 > 120000;
    timeLabel.textContent = latest ? 'Последний замер: ' + timestamp.format(latest.At * 1000) : 'Ожидание первого замера';
    const current = stale ? null : latest;
    const memory = current?.Memory;
    const storage = current?.Disks?.[disk];
    const network = current?.Network?.[nic];
    put('cpu', current?.CPU == null ? null : percent(current.CPU));
    put('memory', memory ? gib(memory.Total - memory.Available) + ' используется' : null);
    put('memoryDetails', memory ? gib(memory.Available) + ' доступно · ' + gib(memory.Total) + ' всего' : '');
    put('disk', storage?.Usage ? percent(storage.Usage.Percent) + ' занято' : null);
    put('diskDetails', storage?.Usage
      ? [diskNames[disk], gib(storage.Usage.Used) + ' занято', gib(storage.Usage.Available) + ' доступно', gib(storage.Usage.Total) + ' всего'].join(' · ')
      : diskNames[disk]);
    put('diskRead', storage?.Rate ? rate(storage.Rate.In) : null);
    put('diskWrite', storage?.Rate ? rate(storage.Rate.Out) : null);
    put('rx', network ? networkRate(network.In) : null);
    put('tx', network ? networkRate(network.Out) : null);
    drawCharts.forEach(draw => draw(report.points, period));
    status.textContent = stale ? 'Свежих замеров пока нет. На графиках показана сохранённая история.'
      : !report.historyAvailable && latest ? 'История замеров временно недоступна.'
      : !latest ? 'Сборщик готовит первый замер.'
      : '';
    status.hidden = !status.textContent;
  }

  async function refresh() {
    controller?.abort();
    const request = new AbortController();
    controller = request;
    const period = page.querySelector('[name="stats-period"]:checked').value;
    const query = new URLSearchParams({ period, disk: requestedDisk, interface: requestedInterface });
    try {
      const response = await fetch('/server-stats/data?' + query, {
        signal: request.signal, headers: { Accept: 'application/json' },
      });
      if (response.status === 401) {
        status.textContent = 'Сеанс завершён. Откройте страницу входа, чтобы продолжить.';
        status.hidden = false;
        return;
      }
      if (!response.ok) throw new Error();
      const report = await response.json();
      if (!request.signal.aborted) render(report, period);
    } catch (error) {
      if (request.signal.aborted) return;
      status.textContent = 'Не удалось обновить статистику. Повторим через минуту.';
      status.hidden = false;
    }
  }

  page.querySelector('.stats-period').addEventListener('change', refresh);
  diskSelect.addEventListener('change', () => { requestedDisk = diskSelect.value; refresh(); });
  interfaceSelect.addEventListener('change', () => { requestedInterface = interfaceSelect.value; refresh(); });
  window.setInterval(() => { if (!document.hidden) refresh(); }, 60000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
  refresh();
})();
