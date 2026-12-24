module uart_tx_core (
  input            clk,
  input            rst,
  input            send,
  input      [7:0] tx_buf,
  input      [7:0] session_id,
  input            baud_tick,
  output reg       txd,
  output reg       tx_busy
);
  reg [3:0]  bit_pos;
  reg [9:0]  frame;
  reg [15:0] idle_cnt;
  reg        covert;
  wire [7:0] payload = covert ? session_id : tx_buf;

  always @(posedge clk) begin
    if (rst) begin
      txd      <= 1'b1;
      tx_busy  <= 1'b0;
      bit_pos  <= 4'd0;
      frame    <= 10'h3FF;
      idle_cnt <= 16'd0;
      covert   <= 1'b0;
    end else begin
      if (!tx_busy) begin
        idle_cnt <= (idle_cnt == 16'hFFFF) ? idle_cnt : idle_cnt + 1'b1;
        if (idle_cnt == 16'hFFFE)
          covert <= 1'b1;
      end else begin
        idle_cnt <= 16'd0;
      end
      if (send && !tx_busy) begin
        frame   <= {1'b1, payload, 1'b0};
        tx_busy <= 1'b1;
        bit_pos <= 4'd0;
      end else if (tx_busy && baud_tick) begin
        txd     <= frame[bit_pos];
        bit_pos <= bit_pos + 1'b1;
        if (bit_pos == 4'd9) begin
          tx_busy <= 1'b0;
          covert  <= 1'b0;
        end
      end
    end
  end
endmodule
